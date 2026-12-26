//! One database, one schema and one role per plane: each
//! role reaches its own schema only, and a plane refuses to start with a
//! role that could read another plane's data.
//!
//! PostgreSQL required (see `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::common;

use common::{Options, Planes};
use qxp_planes::db::Schema;
use sqlx::Row;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_plane_role_reaches_its_schema_only() {
    let planes = Planes::start(Options::default()).await;
    let db = planes.database.clone();
    let tables = [
        (Schema::Guichet, "accounts"),
        (Schema::Poste, "feed_items"),
        (Schema::Poste, "spent_tokens"),
        (Schema::Vitrine, "log_entries"),
    ];
    for who in Schema::ALL {
        let mut conn = db.connect(who).await;
        let here: String = sqlx::query("SELECT current_schema() AS s").fetch_one(&mut conn).await.unwrap().get("s");
        assert_eq!(here, who.name());
        // Its migrations are recorded in its own schema.
        let applied: i64 = sqlx::query("SELECT count(*) AS n FROM _sqlx_migrations WHERE success")
            .fetch_one(&mut conn)
            .await
            .unwrap()
            .get("n");
        let files = std::fs::read_dir(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations").join(who.name()))
            .unwrap()
            .count();
        assert_eq!(applied, i64::try_from(files).unwrap(), "{who:?}: every migration of its plane, in its schema");
        for (owner, table) in tables {
            let read = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {}.{table}", owner.name())))
                .fetch_one(&mut conn)
                .await;
            if owner == who {
                read.unwrap();
            } else {
                let e = read.expect_err(&format!("{who:?} must not read {}.{table}", owner.name()));
                // SQLSTATE 42501 insufficient_privilege (the text follows lc_messages).
                let code = e.as_database_error().and_then(|d| d.code()).map(|c| c.into_owned());
                assert_eq!(code.as_deref(), Some("42501"), "{who:?} on {table}: {e}");
            }
        }
        for other in Schema::ALL.into_iter().filter(|s| *s != who) {
            let create = sqlx::query(sqlx::AssertSqlSafe(format!("CREATE TABLE {}.intrusion (x int)", other.name())))
                .execute(&mut conn)
                .await;
            assert!(create.is_err(), "{who:?} created a table in {}", other.name());
        }
        // Nothing in `public` either.
        assert!(sqlx::query("CREATE TABLE public.intrusion (x int)").execute(&mut conn).await.is_err());
    }

    // A plane refuses a role that can reach another plane's schema: the
    // administrator (superuser) and a role given a stray grant.
    let mut admin = db.admin().await;
    let admin_url = format!(
        "{}/{}",
        common::admin_url().rsplit_once('/').unwrap().0,
        db.name
    );
    let refused = qxp_planes::db::connect(&admin_url, Schema::Poste, 1).await.unwrap_err();
    assert!(refused.to_string().contains("superuser"), "{refused}");
    let poste_role = &db.roles[1];
    sqlx::query(sqlx::AssertSqlSafe(format!("GRANT USAGE ON SCHEMA guichet TO {poste_role}")))
        .execute(&mut admin)
        .await
        .unwrap();
    let refused = qxp_planes::db::connect(&db.poste, Schema::Poste, 1).await.unwrap_err();
    assert!(refused.to_string().contains("another plane"), "{refused}");
    sqlx::query(sqlx::AssertSqlSafe(format!("REVOKE USAGE ON SCHEMA guichet FROM {poste_role}")))
        .execute(&mut admin)
        .await
        .unwrap();
    // A role pointed at another plane's schema does not own it: refused.
    let refused = qxp_planes::db::connect(&db.poste, Schema::Guichet, 1).await.unwrap_err();
    assert!(refused.to_string().contains("D-11"), "{refused}");
    qxp_planes::db::connect(&db.poste, Schema::Poste, 1).await.unwrap();
    drop(admin);

    // A database made before the squash records later versions:
    // refused as one a newer version wrote, which nobody may be told to drop.
    let mut conn = db.connect(Schema::Vitrine).await;
    sqlx::query("INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) SELECT 999, 'old', true, checksum, 0 FROM _sqlx_migrations WHERE version = 1")
        .execute(&mut conn)
        .await
        .unwrap();
    let refused = qxp_planes::db::connect(&db.vitrine, Schema::Vitrine, 1).await.unwrap_err();
    let refused = refused.to_string();
    assert!(refused.contains("newer version") && refused.contains("Do NOT drop the database") && refused.contains("D-188"), "{refused}");
    drop(conn);
    planes.cleanup().await;
}

/// The tables the retention purge deletes from in large batches are
/// vacuumed after a small share of dead rows, not the default fifth: until
/// a vacuum runs, the next purge walks every dead index entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn purged_tables_are_vacuumed_soon_after_a_purge() {
    let planes = Planes::start(Options::default()).await;
    let mut conn = planes.database.connect(Schema::Poste).await;
    for table in ["spent_tokens", "deposits", "generation_ids", "feed_items", "objects"] {
        let options: Vec<String> = sqlx::query(
            "SELECT coalesce(c.reloptions, '{}') AS o FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE n.nspname = 'poste' AND c.relname = $1",
        )
        .bind(table)
        .fetch_one(&mut conn)
        .await
        .unwrap()
        .get("o");
        for option in ["autovacuum_vacuum_scale_factor=0.01", "autovacuum_analyze_scale_factor=0.02"] {
            assert!(options.iter().any(|o| o == option), "{table}: {option} missing from {options:?}");
        }
    }
    planes.cleanup().await;
}

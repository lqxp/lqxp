// `sqlx::migrate!` embeds the migrations at compile time: rebuild when one
// is added or changed (sqlx documents this build script for stable Rust).
fn main() {
    println!("cargo:rerun-if-changed=migrations");
}

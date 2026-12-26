<img src=".github/assets/banner.png" alt="lqxp" width="100%">

<picture><source media="(max-width: 600px)" srcset=".github/assets/picture-phone.png"><img src=".github/assets/picture.png" alt="Guichet. Opens your account and your session. It never handles a message. Poste. Carries encrypted messages and files. No account is written on them. Vitrine. Keeps a public log of keys and releases. Lines are added, never removed. Studio. Lets the devices in a call find each other. It is given no account. Pons. Relays the voice and video of a call. It holds no key to open them." width="100%"></picture>

Work in progress, not reviewed yet: do not use it for anything that matters.

The server of QxChat, and the core every client shares. It carries messages it cannot read.

<picture><source media="(max-width: 600px)" srcset=".github/assets/protocols-phone.png"><img src=".github/assets/protocols.png" alt="The protocols of QxChat: Porta, Ancora, Concordia, Imago, Insigne, Pactum, Orbis, Velum, Sarcina, Susurrus, Aurora, Kêr, Rostra, Via, Cursus, Obolus, Sigillum, Lumen, Vigil. Each is explained in the text below." width="100%"></picture>

<details>
<summary>The protocols, in text</summary>

Their names are Latin, except Kêr, which is Breton.

- **Porta** (door): signs you in, your password unseen by us.
- **Ancora** (anchor): brings your account back with 24 words.
- **Concordia** (harmony): makes your devices work as one account.
- **Imago** (portrait): shows each contact the profile you allow.
- **Insigne** (badge): shows a badge, proved anew in each chat.
- **Pactum** (pact): adds a friend, and lets you check it is them.
- **Orbis** (circle): encrypts chats, for two or for a group.
- **Velum** (veil): delivers messages the server cannot read, under labels that change.
- **Sarcina** (pack): carries files, encrypted before they leave.
- **Susurrus** (whisper): carries voice, camera and screen, encrypted.
- **Aurora** (dawn): tells you of a message with no push service.
- **Kêr** (home, in Breton): brings rooms and channels together.
- **Rostra** (speakers’ platform): publishes channels that anyone can read.
- **Via** (road): links the app to the server, with Tor or not.
- **Cursus** (Rome’s postal service): packs messages in four fixed sizes.
- **Obolus** (small coin): pays with tokens that name no account.
- **Sigillum** (seal): checks that updates and settings are ours.
- **Lumen** (light): puts the server’s keys in a public log.
- **Vigil** (watchman): lets others co-sign that log.

</details>

```sh
cargo build --workspace --locked
cargo run -p qxp-planes --bin qxp -- --help
```

`deploy/production` holds the files to run it with Docker Compose.

`alpha` is this branch: every change arrives here, one commit at a time. `main` is the stable version.

[AGPL-3.0](./LICENSE), Copyright (C) 2026 QxChat. [Contribute](./CONTRIBUTING.md).

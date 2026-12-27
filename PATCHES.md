# What this branch changes in zbus

`mailcraft/rustsec-2026-0724-5.19.0` is zbus **5.19.0** (tag `zbus-5.19.0`, commit
`7518d73d`) with one security fix. MailCraft pins it by commit until every crate it uses is on
zbus 6.9.0 or later. It is not a release of zbus, and nothing else is changed. zbus is by Zeeshan
Ali Khan and the zbus contributors, under the MIT licence (`LICENSE`), which these changes keep.

| | |
|---|---|
| Base | crates.io `zbus` 5.19.0 |
| Advisory | [RUSTSEC-2026-0724](https://rustsec.org/advisories/RUSTSEC-2026-0724.html), GHSA-pw6x-mf6v-82h4: a message with an unknown header field, or before 6.0 an unknown flag, ends the connection to the bus |
| Upstream's fix | fields: [z-galaxy/zbus#2251](https://github.com/z-galaxy/zbus/pull/2251) (`49c1cae3`, `3aade28b`), in 6.9.0; flags: `94f623fd`, in 6.0.0 |
| Upstream's 5.x | asked for in [z-galaxy/zbus#2264](https://github.com/z-galaxy/zbus/issues/2264); no fixed 5.x release yet |

## Commits

1. **Ignore unknown header fields and flags.** 6.x reads headers with a parser that 5.19.0 doesn't
   have, so the fix is written anew for 5.x with the same behaviour: fields with codes that zbus
   doesn't know are skipped by their signature, without decoding their values; code 0 stays an
   error; unknown flag bits are dropped. What is skipped is bounds-checked, at most 64 containers
   deep, and takes no memory that grows with the message. `zbus/src/message/unknown.rs` has the
   tests: three of them fail on 5.19.0.
2. **Take zvariant, zbus_names and zbus_macros from crates.io.** Other crates share those types
   with zbus. Taken from this repository they would be different types, and those crates wouldn't
   build. Only `zbus` itself comes from here.
3. This file.

## Kept as it is in 5.19.0

Names in a received header (interface, member, error, sender) aren't validated until they are
read, and `Message::header` panics at an invalid one. dbus-daemon and dbus-broker refuse such
messages from their sender, so none arrives over a bus; a peer-to-peer connection has no such
guard. 6.x checks them as the message comes in.

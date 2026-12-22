# Attesting a node

How a self-managed node gets its secrets, such as the token it joins its
cluster with. It first proves which machine it is and what it booted, and the
answer can only be read by that machine.

The machine config holds no secrets, because anyone who can reach the boot
server can read it. It says where to ask for them instead. The installed node
asks, not the installer: a secret the installer fetched would lie unencrypted
on the EFI system partition until the first boot. The agent asks each time it
runs kubeadm, so a token can be short-lived, and keeps the answer in memory.

## In the machine config

```json
"secrets": {
  "url": "http://10.0.0.5:8080",
  "key": "<the server's P-256 public key, DER SubjectPublicKeyInfo, base64>"
}
```

The site signs the config, so `key` is how the node knows the server. The
server can then hold a key of its own, and not the site's.

Where kubeadm's configuration needs the token it has
`${CRUCIBLE_JOIN_TOKEN}`, which the agent replaces. A config that asks for
secrets and has no such place is an error, and so is the reverse.

## Whose node it is

What the firmware measures is the same whoever configured the node. Someone
who takes an accepted machine, clears its TPM and gives it a config of their
own would pass on that alone. So the agent measures the site too, into
**PCR 14**, which neither the firmware nor the kernel uses:

- **Open.** Before it uses anything from the machine config, the agent extends
  the PCR with the SHA-256 of the site's public key, the `keyid` of the
  config's signature. The node can attest only while the PCR has that value.
- **Closed.** The agent extends it again, with
  `SHA-256("crucible attest closed\n")`, as soon as it has its secrets and
  before it runs kubeadm. A node that needs none does it before CRI-O and
  kubelet start. Nothing but a reset undoes it, so a pod that gets root later
  can't ask for secrets in the node's name.

kubeadm's retries use the token the agent already has. If they fail for half an
hour, or the agent loses the token, the node reboots and attests again. It
hasn't joined yet, so it runs nothing that would miss it.

## The exchange

Two requests, over plain HTTP: what's secret is encrypted and what matters is
signed. Bodies are JSON, and binary values are base64 (standard, padded). TPM
structures are as the TPM marshals them.

### 1. `POST /v1/attest/begin`

| Field | What it is |
| --- | --- |
| `endorsementKey` | `TPMT_PUBLIC` of the endorsement key (EK), P-256, template L-2 |
| `endorsementCertificate` | Its maker's certificate in DER, if the TPM has one |
| `attestationKey` | `TPMT_PUBLIC` of an attestation key (AK) |
| `nonce` | 32 random bytes |

The server:

1. looks up the machine ID, which is the SHA-256 of `endorsementKey`, and
   answers 403 if it isn't an accepted machine, or if its certificate isn't
   good enough for how it was accepted;
2. checks the EK has exactly the template's attributes, policy and
   algorithms;
3. checks the AK is an ECC P-256 key with ECDSA and SHA-256, whose attributes
   include `fixedTPM`, `fixedParent`, `sensitiveDataOrigin`, `restricted` and
   `sign`, and not `decrypt`;
4. makes 32 random bytes, the **session secret**, and encrypts them with
   `TPM2_MakeCredential` to the EK and the AK's name.

| Answer | What it is |
| --- | --- |
| `session` | An opaque name for this exchange, valid once and for two minutes |
| `credential` | `TPM2B_ID_OBJECT` |
| `secret` | `TPM2B_ENCRYPTED_SECRET` |
| `signature` | The server's ECDSA P-256 signature in ASN.1, with SHA-256 |

Only a TPM that holds both keys can recover the session secret
(`TPM2_ActivateCredential`). That's what proves the machine's identity.

It says nothing about the server: anyone can encrypt a session secret to a
machine's public keys. So `signature` is over `"crucible attest v1 begin\n" ||
T1`, and the node checks it before it goes on. `T1` is the SHA-256 of the
request's body, `session`, `credential` and `secret` (the last two decoded),
each preceded by its length as a big-endian 64-bit number. The nonce makes each
request different, so an answer from an earlier boot can't be replayed to make
the node use that session's keys again.

### 2. `POST /v1/attest/finish`

| Field | What it is |
| --- | --- |
| `session` | From the first answer |
| `want` | What it asks for, a list: `joinToken`, `varKey`, `bootKey`, `vouch`, `backup`, `restore`. It's empty only with `giveBootKey` |
| `quote` | `TPMS_ATTEST`: PCRs 0 to 7 and 14 of the SHA-256 bank, signed by the AK |
| `signature` | `TPMT_SIGNATURE` |
| `pcrs` | The nine PCR values, in that order |
| `eventLog` | The firmware's event log (`binary_bios_measurements`) |
| `cluster` | Only from a node that makes a cluster, see [below](#a-new-cluster) |
| `bootKeyID`, `giveBootKey` | Only to a [key server](#boot-keys) |
| `vouchNonce` | Only with `vouch`: 32 bytes, see [below](#being-vouched-for) |
| `backupDigest`, `backupSize` | Only with `backup`, to a [backup server](#backups) |

The quote's `extraData` is
`SHA-256("crucible attest v1 quote\n" || session secret)`, so it's fresh and
from the machine that recovered the secret.

The server ends the session, whatever comes of it, and then checks that:

1. the signature is the AK's, `extraData` is right, the quote covers exactly
   those PCRs, and `pcrs` hash to its digest;
2. PCR 14 says that the node runs this site's config, and hasn't had its
   secrets yet. A node that asks for `backup` and nothing else may have
   closed it once, as one that runs has (see [Backups](#backups));
3. the event log replays to PCRs 0 to 7, and leaves none of them unexplained;
4. every program the firmware loaded, according to PCR 4, is a node kernel of
   the current release or, during an upgrade, of the one before. The log's
   event types aren't covered by the quote, so an event in PCR 4 that isn't
   understood is refused too;
5. Secure Boot was on, and after PCR 7's separator only the site's certificate
   verified anything. Before it there may be others, such as Microsoft's for a
   network card's firmware.

The fifth check isn't enough without the fourth. A firmware records each
certificate only once, so if a network card's firmware was signed by
Microsoft, a boot loader signed by Microsoft isn't seen in PCR 7.

Any failure is a 403, without saying which check it was. The server's log says.

| Answer | What it is |
| --- | --- |
| `sealed` | The secrets, encrypted |
| `signature` | The server's ECDSA P-256 signature in ASN.1, with SHA-256 |

With `T` the SHA-256 of these three, each preceded by its length as a
big-endian 64-bit number: the first request's body, its answer's body, and the
second request's body, byte for byte as sent:

- `sealed` is AES-256-GCM with a nonce of 12 zero bytes and no additional
  data. The key is `HKDF-SHA256(secret = session secret, salt = T, info =
  "crucible attest v1 answer")`. It's used once, so the nonce can be fixed.
- `signature` is over `"crucible attest v1 answer\n" || T || sealed`. The node
  checks it before it decrypts.

Inside is JSON with what the node asked for, and nothing else:

| Field | What it is |
| --- | --- |
| `joinToken` | A token to join the cluster with, such as `abcdef.0123456789abcdef`. A server in a cluster makes it only when it's asked for |
| `varKey` | The key of a `/var` that another machine made, encrypted to this machine's TPM by `crucible recovery transfer`, in base64 |
| `vouch` | The server's [word](#being-vouched-for) that the machine attested, in base64 |
| `bootKey` | The [boot key](#boot-keys) with the ID in `bootKeyID`, 32 bytes in base64 |
| `backup` | A token that uploads [one snapshot](#backups) |
| `restore` | `token` and `key`, 32 bytes in base64, that download the [snapshot to restore from](#restoring) |

If one of them isn't there the server refuses the request. The node refuses
fields it doesn't know, and an answer without what it asked for.

## Being vouched for

A machine that's to be a control-plane node has to show [another control-plane
node](self-managed.md#more-control-plane-nodes) that it attests. That node
makes 32 random bytes, and the machine passes them on as `vouchNonce`. `vouch`
is the server's ECDSA P-256 signature in ASN.1, with SHA-256, over
`"crucible attest v1 vouch\n" || machine ID in hex || vouchNonce`.

It says only that this machine attested after the number was made. Whether it
may have the cluster's keys is for its signed machine config to say.

## Boot keys

A node can need a key from the network to open its `/var`, see [A key from the
network](node-trust.md#a-key-from-the-network). It makes that **boot key**
itself, and gives it to every key server it has, so the servers never have to
agree on one or talk to each other.

- **Giving one.** `giveBootKey` is the key in AES-256-GCM, with a nonce of 12
  zero bytes and no additional data. The encryption key is `HKDF-SHA256(secret =
  session secret, salt = T2, info = "crucible attest v1 boot key")`, where `T2`
  is made like `T` from the first request's body and its answer's. When the
  server answers, the key is on its disk. Giving one it already has is fine.
- **Asking for one.** `want` has `bootKey`, and `bootKeyID` says which: the
  first 16 hex digits of `SHA-256("crucible boot key id\n" || key)`.

A server keeps up to four for a machine and never replaces or deletes one, so a
power cut while a node changes its key can't lose the one its disk still needs.

`crucible keyserver` is that server. It has no other secrets to give, and takes
no announcements. Run it as a user of its own, on a machine apart from the
nodes:

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out server.key
mkdir -p clusters && mkdir -m 700 keys
crucible keyserver cluster-file --site-key site.pub --kernel-certificate db.crt \
  --kernel kernel.signed.efi --withdraw-key withdraw.pub \
  --machine <machine ID> > clusters/prod.json
crucible keyserver --address 10.0.0.6:8081 --key server.key \
  --clusters clusters --keys keys
```

- **`clusters/`** has a file for each cluster: its site key, its kernels'
  certificate and digests, and the machines it accepted. A change counts at
  once. Add a release's kernel before the first node restarts with it, and
  leave the old one there until the last has. A machine in two files gets
  nothing. Whoever can write here decides who gets keys. Nothing updates these
  files from the cluster yet.
- **`keys/`** has the boot keys, unencrypted, so encrypt that machine's own
  disk. Back it up: if every server has lost a machine's key, only the site's
  recovery key opens its `/var`.
- **Withdrawing a machine.** Its cluster does that when its `Machine` is
  [retired](resources.md#withdrawing-from-the-key-servers), and so can a person,
  by taking it out of the cluster's file. Either way it gets no key the next
  time it boots; until then it keeps running.
- **`keys/`** also has `<machine ID>.withdrawn` for each machine that a cluster
  withdrew. Only `crucible keyserver restore --keys keys <machine ID>` undoes
  it.

### Withdrawing a machine

`POST /v1/withdraw` is how a cluster takes one of its machines away. The cluster
can't add one, so its withdraw key is no use for getting a disk's key. The
request has:

| Field | What it is |
| --- | --- |
| `withdrawal` | JSON, in base64: `cluster`, the name of the cluster's file without `.json`, `machine`, the machine's ID, and `time`, when it was made, in Unix time |
| `signature` | ECDSA P-256 in ASN.1, with SHA-256, over `"crucible keyserver v1 withdraw\n" \|\| withdrawal`, by the key in the cluster file's `withdrawKey` |

The server refuses a withdrawal more than five minutes from its own clock.
If the cluster's file lists the machine, the server writes the withdrawal to its
disk, and from then on refuses the machine, whatever the files say. A machine
that the file doesn't list is no business of that cluster's, and nothing is
written. Either way the answer, once that's done, has `signature`, the server's,
over `"crucible keyserver v1 withdrawn\n" || withdrawal`, so only the server
can say that it's done. Saying it again is fine.

## Backups

A control-plane node sends each snapshot of etcd to the site's backup
servers ([Backup and restore](self-managed.md#where-it-goes)). They're in its
machine config as `backupServers`, a list like `secrets`, and nowhere else:

1. It attests to each with `want` `backup`, and `backupDigest` and
   `backupSize`, the SHA-256 of the sealed snapshot, 32 bytes in base64, and
   its size in bytes. `backup` in the answer is a token for that snapshot
   alone, for 30 minutes. A machine has one token at a time: attesting
   again ends the one it had. The node has long closed PCR 14, so for this,
   and only when it asks for nothing else, the server takes the PCR closed
   once as well as open. The token is no secret: it puts one snapshot under
   this machine's name, and anything with root on a control-plane node has
   etcd's data and the cluster's keys already.
2. It sends the snapshot with `PUT /v1/backups/<token>`, once: the token is
   spent whether that works or not.
3. The server checks that it has that digest and size, and that its
   [header](self-managed.md#whats-in-a-snapshot) names the machine that
   attested and an ID that can name a file. It writes it to its disk as
   `<cluster>/<ID>.backup`, where `<cluster>` is the name of the cluster's
   file, and answers with `location`, that path, and `signature`, the
   server's, over `"crucible backup v1 kept\n" || digest || location`. The
   node believes only that.

A snapshot already there with that name isn't replaced: the same one again
gets the same answer, another one is refused.

The digest is in the attested request, so nobody on the way can change the
snapshot, and the snapshot is sealed to the site's recovery key already, so
none of this needs TLS.

`crucible backup serve` is that server. It reads the [key
server's](#boot-keys) `clusters/` files, and takes snapshots only from the
machines in a file's `controlPlane` (`crucible keyserver cluster-file
--control-plane`), which have to be in its `machines` too. With `--withdrawn`
and the key server's `keys/`, it refuses a withdrawn machine.

## Restoring

The seed that [restores a cluster](self-managed.md#restoring) gives the
snapshot it has to the machine whose signed config, in the boot server's
`--machines`, says `"action": "Restore"`, with the snapshot's CA as
`caCertHash`. The machine attests with `want` `restore`, and gets a `token`,
good for one download within 30 minutes, and a `key`.

`GET /v1/restore/<token>` sends the snapshot, opened: the cluster's keys
with their length, and etcd's data, as in a
[snapshot](self-managed.md#whats-in-a-snapshot). It comes in chunks of at
most 1 MiB, each AES-256-GCM with `key`, with its length in front, 4 bytes
big-endian. A chunk's nonce is 4 zero bytes and its number, 8 bytes
big-endian, from 0, and its additional data one byte, 1 for the last and 0
for the others, so the machine finds a stream that's cut short or put
together from others.

## A new cluster

The node that runs `kubeadm init` makes the cluster's CA, and has to tell the
site which one it is. `cluster` is JSON, in base64, with two certificates in
PEM: `ca`, and `admin`, which the CA issued for the admin key in the node's
machine config. The quote's `extraData` is then
`SHA-256("crucible attest v1 quote, new cluster\n" || session secret ||
SHA-256(cluster))`, so the TPM vouches for the CA as it does for what the
machine booted.

The server also checks that the CA signed both certificates, and that the
admin's is for a client, isn't a CA and is good for at most a day from now. A
node whose clock is wrong fails that, and the server's log says what the clock
was. It then keeps `<machine ID>.ca.crt` and `<machine ID>.admin.crt` in the
`--secrets` directory. If the machine comes back with another CA, it's refused
until someone removes the first. A boot server that belongs to a cluster
(`--namespace`) takes no new ones.

## Announcing a machine

A blank machine isn't a node yet, and may be one the site has never seen. Its
installer announces it, so that someone can accept it:

1. `POST /v1/machines/begin` is the same request and answer as
   `/v1/attest/begin`, for any machine.
2. `POST /v1/machines/finish` has:

| Field | What it is |
| --- | --- |
| `session` | From the first answer. It's no good for `/v1/attest/finish` |
| `facts` | JSON, in base64: `manufacturer`, `model`, `serial`, `macs`, the `recoveryRecord` of a `/var` on the disk, 4096 bytes in base64, and `damaged` if the OS on the disk can't start |
| `proof` | HMAC-SHA256, with the session secret as key, over `"crucible machine v1 announce\n" \|\| T` |

`T` is as above, over the first request's body, its answer's body, and the
decoded `facts`. The proof shows that the machine with this TPM sent them. It
doesn't show that they're true: only the TPM's certificate is checked.

The answer has the machine's orders, for a machine that already has a node:

| Field | What it is |
| --- | --- |
| `orders` | JSON, in base64. `reinstall` is the `Machine`'s `spec.reinstall`, `reset` is when the operator ordered a [repair](node-trust.md#by-the-cluster) by reinstalling, `wipe` is the same for a repair by wiping, and `repair` is true if the facts said `damaged`. It's `{}` for a machine that isn't accepted |
| `signature` | The server's, over `"crucible machine v1 orders\n" \|\| T' \|\| orders`, where `T'` covers the first request's body, its answer's body, and the second request's body |

The installer checks the signature with the key of the `secrets` server in the
machine config. Its own nonce is in the first request, so an old answer is no
good. Without a good one it does nothing to the node. It follows `wipe` only if
the machine config, which the site key signed, says `"wipe": true`. `repair` can
only write the OS again and keeps `/var`, so it's enough that the machine itself
says it's damaged.

The certificate has to be for the endorsement key, have the usage
`tcg-kp-EKCertificate`, and lead to a root in `--tpm-makers`. It counts even
if it has run out since it was issued, because the key is in the TPM for good.

## What it doesn't do

- **It doesn't accept machines.** A person does, on the
  [`Machine`](resources.md#machine). A key made in software passes everything
  here, so unless they say otherwise the server also wants a certificate from
  a TPM maker the site trusts. That shows that a TPM is real, not that it's
  yours.
- **It doesn't prove what runs now**, only what the firmware started. After a
  kexec the quote still describes the first kernel, until `crucible-init`
  measures the next one.
- **It doesn't survive a stolen AK or EK**, which would mean a broken TPM.
  Recorded answers could then be decrypted too.
- **A tampered bus.** Someone who can change what passes between the mainboard
  and a separate TPM chip can make it quote what they like.

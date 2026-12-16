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

Only a TPM that holds both keys can recover the session secret
(`TPM2_ActivateCredential`). That's what proves the machine's identity.

### 2. `POST /v1/attest/finish`

| Field | What it is |
| --- | --- |
| `session` | From the first answer |
| `want` | What it asks for, a list: `joinToken`, `varKey` |
| `quote` | `TPMS_ATTEST`: PCRs 0 to 7 and 14 of the SHA-256 bank, signed by the AK |
| `signature` | `TPMT_SIGNATURE` |
| `pcrs` | The nine PCR values, in that order |
| `eventLog` | The firmware's event log (`binary_bios_measurements`) |
| `cluster` | Only from a node that makes a cluster, see [below](#a-new-cluster) |

The quote's `extraData` is
`SHA-256("crucible attest v1 quote\n" || session secret)`, so it's fresh and
from the machine that recovered the secret.

The server ends the session, whatever comes of it, and then checks that:

1. the signature is the AK's, `extraData` is right, the quote covers exactly
   those PCRs, and `pcrs` hash to its digest;
2. PCR 14 says that the node runs this site's config, and hasn't had its
   secrets yet;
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

If one of them isn't there the server refuses the request. The node refuses
fields it doesn't know, and an answer without what it asked for.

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
| `facts` | JSON, in base64: `manufacturer`, `model`, `serial`, `macs`, and the `recoveryRecord` of a `/var` on the disk, 4096 bytes in base64 |
| `proof` | HMAC-SHA256, with the session secret as key, over `"crucible machine v1 announce\n" \|\| T` |

`T` is as above, over the first request's body, its answer's body, and the
decoded `facts`. The proof shows that the machine with this TPM sent them. It
doesn't show that they're true: only the TPM's certificate is checked. The
answer is `{}`.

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

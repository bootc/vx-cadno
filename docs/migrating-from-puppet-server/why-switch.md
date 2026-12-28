# Deciding whether to switch to vx-cadno

For operators deciding whether to move off OpenVox Server's built-in CA. Back to
the [README](../../README.md).

This compares vx-cadno with the certificate authority in OpenVox Server 9.3.0. To
switch, follow the [migration guide](../migrating-from-puppet-server.md).

Switch if you need to issue and revoke certificates while a host is down, protect
the CA key better, or run this service apart from your compile servers. Stay if
one OpenVox Server is enough, you depend on something under
[Limitations](#limitations), or you cannot keep every host's CRL copy refreshed.

## Advantages

- Several active replicas on PostgreSQL, MySQL, etcd or Redis
  ([storage backends](../storage-backends.md)). Filesystem (the default) and
  SQLite allow one instance. OpenVox Server locks within one process and keeps
  state in local files.
- A separate process holds the CA key by default, so a memory disclosure in the
  network-facing one cannot leak it. Code running there [can still read the
  stored key](../ca-key-security.md#what-the-split-does-not-cover).
- Optional [key encryption at
  rest](../ca-key-security.md#ca-key-encryption-at-rest) or
  [OpenBao](../openbao-transit.md). OpenVox Server reads an unencrypted key file.
- ECDSA keys as well as RSA, the default (`ca_key_algo`, `leaf_key_algo`).
  OpenVox Server generates RSA only.
- Stricter requests: CSR key strength checks, [rate
  limits](../configuration.md#rate-limit), a 1 MiB body limit and [autosign
  safeguards](../configuration.md#the-autosign-executables-path).
- Renewal revokes the old certificate, [after 24 hours by
  default](../configuration.md#delayed-supersession). `DELETE
  /certificate_status` revokes before deleting; OpenVox Server only deletes.
- Optional scheduled removal of expired CRL entries
  (`enable_expired_cert_cleanup`). OpenVox Server drops them by itself only when
  re-signing a CRL close to expiry; to remove them sooner, you stop it and run
  `puppetserver ca prune --remove-expired`.
- [Prometheus metrics](../metrics.md) (off by default), optional
  [OCSP](../configuration.md#serving-ocsp) for non-agent verifiers, and [signed
  releases with SBOMs](../installing.md#verifying-what-you-downloaded).

## Limitations

- The CRL lasts 30 days by default, not 5 years. Read [CRL
  lifetime](differences.md#crl-lifetime) before you switch.
- There is [one administrator tier](differences.md#authorisation-parity), with no
  per-route rules as in `auth.conf`.
- Authorisation extensions in CSRs are [always
  stripped](differences.md#auth-arc-oid-stripping). There is no
  `allow-authorization-extensions`.
- No CRL upload ([#413](https://github.com/voxpupuli/vx-cadno/issues/413)),
  infrastructure CRL, `prune`
  ([#647](https://github.com/voxpupuli/vx-cadno/issues/647)), `delete`
  ([#649](https://github.com/voxpupuli/vx-cadno/issues/649)) or multiple names in
  `--certname` ([#646](https://github.com/voxpupuli/vx-cadno/issues/646)). See the
  [command mapping](differences.md#cli-command-mapping).
- You must [keep OpenVox Server's CRL copy
  current](../migrating-from-puppet-server.md#step-8-keep-openvox-servers-crl-current).
- OpenVox Server still compiles catalogs, so this is one more service.
- vx-cadno is in
  [beta](../development/releasing/versioning.md#what-the-version-number-promises).

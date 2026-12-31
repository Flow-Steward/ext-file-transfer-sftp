# Maintained AWS compatibility graph

File Transfer 0.3.26 ships `botocore 1.45.11+flowsteward.1`,
`aiobotocore 3.11.0+flowsteward.3`, official `python-dateutil 4.0.0` and
`tzdata 2026.6`. The two local versions identify Flow Steward's maintained
compatibility forks. They are not upstream releases or an upstream support claim.

The 0.3.26 release rebuilds Botocore from the official 1.45.11 wheel and updates
the exact Botocore requirement in the Aiobotocore compatibility wheel. The
Aiobotocore local revision increases because its dependency metadata changes.

Official PyPI metadata, checked on 2026-12-29, lists botocore
>=1.44.21,<1.44.24 and python-dateutil <3 for aiobotocore 3.11.0.
Botocore 1.45.5 accepts python-dateutil 4.0.0. The maintained wheels pin
the exact tested dateutil version, and aiobotocore pins the exact maintained
botocore wheel.

The botocore fork changes its distribution/runtime version and its dateutil pin.
Its runtime implementation and service models are otherwise the official
1.45.5 files. The aiobotocore fork changes its distribution/runtime version,
its two peer pins, adds the upstream HTTP 429 retry checker to its copied
asynchronous retry-condition list, and copies a caller's presigned POST conditions before adding
bucket/key conditions. That last change ports the actual botocore 1.43.127
`generate_presigned_post` fix to the separately maintained asynchronous method.
Without it, two real presign calls contaminate the caller's original conditions
and the second policy with the first object's key. The regression demonstrates
that failure before the patch and verifies both resulting policies afterwards.

The official botocore 1.43.127-to-1.44.2 Python implementation changes make
standard retries the default, enable the previously gated retry policy, classify
unmodeled HTTP 429 responses as throttling, require HTTPS for bearer-token auth,
and honor the sign-in region for login-token refresh. The async retry condition
list duplicates upstream code and needs the added `ThrottlingStatusCodeChecker`;
without it the new real retry-context controls fail on empty and unmodeled 429
responses. Controls retain modeled nonretryable errors, nonthrottling 403 errors,
and the configured attempt cap. Other changed retry behavior is imported from
botocore or already present behind its now-enabled compatibility flag. The
extension explicitly sets standard mode with one SDK attempt, retaining its own
bounded read retries and single commit attempt. Bearer auth and login-token
providers remain outside its explicit-key-only S3 contract. The botocore service
models are retained unmodified, including the new 1.44.3 models.

The 1.44.2-to-1.44.3 comparison finds one Python implementation change outside
the version identity: RPC v2 CBOR serialization now derives Content-Type from
the request event-stream shape independently of Accept. This extension uses
S3 REST/XML, whose service model is unchanged. All new upstream service models
and the serializer fix are retained verbatim. The aiobotocore .3 update only
changes its version identity and exact botocore peer pin; its two code fixes
are byte-identical to .2.

The 1.44.3-to-1.44.4 official wheel comparison finds no Python implementation
change beyond the version identity. Decompressed S3 model content is unchanged;
all upstream service-model updates and additions are retained verbatim. Gzip
members are compared after decompression to distinguish model changes from
compression metadata. The aiobotocore .4 update changes only its version identity
and exact botocore peer pin; its presigned POST and HTTP 429 implementation
patches are byte-identical to .3. The dateutil 4.0.0 compatibility pins remain.

The official 1.44.4-to-1.44.7 comparison shows request-independent User-Agent
caching, Kinesis retry classification, and service-model changes. The S3
multipart create, upload-part and abort responses gain an optional version ID.
The extension's S3 requests continue to use the same modeled inputs. The
aiobotocore .5 build changes its version identity and exact botocore peer pin.
The presigned POST and HTTP 429 implementation patches are identical to .4.

The official 1.44.7-to-1.44.9 wheel comparison finds no Python implementation
change beyond the version identity. Decompressed S3 model content is unchanged.
The aiobotocore .6 build updates its version and exact botocore pin while
retaining the HTTP 429 and presigned POST patches.

The official 1.44.9-to-1.44.11 wheel comparison finds no Python implementation
change beyond the version identity. Decompressed S3 model content is unchanged.
The aiobotocore .7 build updates its version and exact botocore pin and retains
the HTTP 429 and presigned POST patches.

The official 1.44.11-to-1.44.12 wheel comparison finds no Python implementation
change beyond the version identity. The S3 service model and endpoint entries
are unchanged. The update adds ELB Proxy models and updates WAFv2 models and
endpoint entries for Route 53 Profiles and API Gateway in isolated partitions.
The aiobotocore .8 build updates its version and exact botocore pin and retains
the HTTP 429 and presigned POST patches.

The official 1.44.12-to-1.44.13 wheel comparison finds no Python implementation
change beyond the version identity. The S3 service model and endpoints are
unchanged. The update refreshes CloudWatch, Elasticsearch, Marketplace
Agreement, Neptune Analytics, OpenSearch, and RDS service models. The
aiobotocore .9 build updates its version and exact botocore pin and retains
the HTTP 429 and presigned POST patches.

The official 1.44.13-to-1.44.15 comparison finds two Python implementation
changes beyond the version identity. The signer forwards the operation name to
the signing event, and the S3 client uses it to keep SigV4 for GetPart presigned
URLs. The aiobotocore .10 build forwards the same argument from its copied
async signer and retains the HTTP 429 and presigned POST patches. An offline
regression verifies the GetPart signature with the real async client. The S3
model adds GetPart and two bucket storage class operations. The extension’s S3
operations retain their request parameters and endpoint rules.

The official 1.44.15-to-1.44.17 comparison finds changes to service models
outside S3 and to the Python version string. The S3 model and endpoint data
match the prior build. The aiobotocore .11 build updates the exact botocore
pin and retains the HTTP 429, presigned POST, and GetPart signing patches.

Botocore 1.44.18 updates the DevOps Agent, Network Manager, and RDS service
models and the Python version string. The S3 model and endpoint data match
1.44.17. The aiobotocore .12 build updates the exact botocore pin and retains
the HTTP 429, presigned POST, and GetPart signing patches.

Botocore 1.44.19 fixes byte counts in synchronous buffered reads and
checksums, and corrects a monitoring log message. File Transfer streams S3
responses through aiobotocore’s async `read()` method. The S3 model and endpoint
rules match 1.44.18. The aiobotocore .13 build updates the exact botocore pin
and retains the HTTP 429, presigned POST, and GetPart signing patches.

Botocore 1.45.0 updated request signing, credential refresh, retry handling,
and request validation. The inherited signing and paginator code includes
the upstream changes. File Transfer uses explicit credentials and endpoints,
sends upload parts as bytes, and limits the SDK to one attempt. The updated
S3 model changes GetPart documentation, and the endpoint data adds sa-west-1.
The aiobotocore .14 build preserved the async retry and presigning patches.

The 1.45.1 compatibility wheel updated the upstream botocore source. The
aiobotocore .15 wheel pinned that build and retained the existing patches.

The 1.45.5 compatibility wheel and aiobotocore .16 refresh the upstream
Botocore baseline and preserve the existing compatibility patches. The 1.45.7 compatibility wheel updates its official base, and the aiobotocore .17 wheel pins that exact build. The 1.45.6 compatibility wheel updates its official base, and the aiobotocore .17 wheel pins that exact build.

Aiobotocore 3.11.0 incorporates the previously maintained presigning and TLS retry adaptations. Its local wheel keeps the exact Botocore 1.45.9 and dateutil 4.0.0 pins. The updated Aiobotocore wheel has no local implementation changes.

Existing transport tests exercise real S3 client creation, the S3 service model,
XML parsing, request signing, TLS transport, pinned endpoints, conditional writes,
multipart uploads, streaming reads, limits, cancellation, deadlines and explicit
credentials.

The AWS files use dateutil's `parser.parse`, `tzutc` and `tzlocal` interfaces.
Dateutil 4 retains these interfaces. Its major changes since 2.9 are Python 3.11
minimum support, removal of six, a timezone-file implementation with tzdata
fallback and stricter `isoparse` numeric fields. This bundle uses Python 3.12.
An installed-graph control checks every runtime version and active peer requirement
against the manifest, plus distribution/runtime AWS version consistency.
Real timestamp controls cover S3 ISO/RFC822 GMT responses, explicit offsets,
numeric/string epochs and credential expiry parsing. Malformed ISO controls
also establish that the actual new dateutil implementation is installed.
SFTP, FTP/FTPS and Dropbox behavior remains covered by the full extension suite.

`dependency-sources.json` records each official PyPI wheel URL and SHA-256,
public base identity, local wheel identity/hash and exact source/metadata patch
hash. `patches/*.json` contains exact replacements bound to original file hashes.
The rebuilder changes only those recorded files, renames dist-info and recomputes
RECORD; upstream licenses and all other files are retained. All versions remain
under their original package names. Security tooling must query the public base
version as well as retaining the full local version in reports; a local suffix
must never hide an upstream advisory.

To reproduce, download the two official wheels from the URLs in the source
manifest into an empty directory, then run:

```sh
python scripts/rebuild_aws_wheels.py /path/to/official-wheels /path/to/output
```

The script rejects upstream or patch hash mismatches and verifies the rebuilt
wheel hashes. CI reproduces both wheel hashes from the official source wheels on Linux
and compares them with the committed wheels. Bundle validation rejects local versions
without matching same-package/public-version provenance, a hashed official PyPI
source URL, existing bound patches and a manifest-locked local wheel.

This compatibility promise is restricted to this extension and this exact graph.
No arbitrary AWS service or alternate credential-provider support is claimed.
Tests use explicit test keys and a local TLS S3 protocol server; authenticated
AWS/MinIO integration is skipped without supplied service credentials. The
extension's explicit-key-only isolated session and its network boundaries remain
unchanged. Future public versions require a fresh source comparison and tests,
or removal of these forks once upstream supports the required graph.

Primary sources checked for this update:

- [Botocore 1.45.9 official PyPI metadata](https://pypi.org/pypi/botocore/1.45.9/json)
- [Aiobotocore 3.11.0 official PyPI metadata](https://pypi.org/pypi/aiobotocore/3.11.0/json)
- [Botocore retry implementation at 1.45.5](https://github.com/boto/botocore/blob/1.45.5/botocore/retries/standard.py)
- [Aiobotocore retry implementation at 3.10.0](https://github.com/aio-libs/aiobotocore/blob/3.10.0/aiobotocore/retries/standard.py)
- [Botocore 1.45.10 official PyPI metadata](https://pypi.org/pypi/botocore/1.45.10/json)
- [Botocore 1.45.11 official PyPI metadata](https://pypi.org/pypi/botocore/1.45.11/json)

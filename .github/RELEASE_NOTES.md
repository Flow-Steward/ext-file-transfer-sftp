# File Transfer 0.3.15

- Rebuilt botocore from the official 1.44.15 wheel with the existing python-dateutil 4.0.0 compatibility pin.
- Rebuilt aiobotocore 3.10.0+flowsteward.10 with the new botocore pin. The async signer now applies botocore’s SigV4 presigning rule for S3 GetPart. The existing HTTP 429 and presigned POST fixes carry forward.

[Changes from 0.3.14](https://github.com/Flow-Steward/ext-file-transfer-sftp/compare/v0.3.14...v0.3.15)

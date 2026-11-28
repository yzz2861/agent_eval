# Confidential metadata report

Findings: 1  
Needs review: 1

## examples/confidential_metadata.py

Review required: derived data carrying 'phone' reaches public interface
'publish_summary', but the transformation through 'summarize_phone' is not
fully known. Removing the original field alone cannot prove declassification.

### 1. review: publish_summary (line 14)

- Fields: phone
- Unknown propagation: summarize_phone
- Why: Review required: derived data carrying 'phone' reaches public
  interface 'publish_summary', but the transformation through
  'summarize_phone' is not fully known. Removing the original field alone
  cannot prove declassification.
- Flow: source phone (line 8)
- Flow: unknown summarize_phone (line 8)
- Flow: field phone_token (line 8)

# Compliance Rules Overview

Automated compliance checks provide **preliminary indicators only**, not legal advice or certification.
- **India Rule Pack (`src/mcp_auditor/audit/compliance/india_auditor.py`)**:
  - `IN-DPDP-001`: Privacy Policy & DPDP Act 2023 notice
  - `IN-ITACT-001`: Grievance Officer & Contact Disclosure (IT Act 2000 / SPDI / E-Commerce Rules)
  - `IN-ECOM-001`: Terms and Conditions
  - `IN-ECOM-002`: Refund and Cancellation Policy
  - `IN-BIZ-001`, `IN-BIZ-002`, `IN-BIZ-003`: About Us, Contact Us, Pricing transparency
  - **Razorpay Readiness Checklist**: Checks presence of required policy/business pages without claiming approval or fabricating missing details (`INPUT_REQUIRED`).

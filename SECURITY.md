# Security

Report vulnerabilities privately to karkhov@shixpeer.com. Do not include wallet
seeds, private keys or live API credentials. Do not open public issues containing
customer wallet histories. Source-code licensing does not grant data redistribution.

Keep the API on loopback or behind TLS; use a random key per tenant and an independent
internal key. Authentication is required for checks, source inventory and results.
Job IDs alone do not authorize result access. No keys are embedded in the image.

This API does not sign, broadcast, custody or recover funds. Checks may be incomplete,
stale or incorrect. Treat unknown and unavailable as coverage limitations.

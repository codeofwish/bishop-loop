# Security

Bishop Loop is a security tool, so we take reports seriously. If you find a way to change a sealed run without `verify` failing, to get a secret into the run log, or to make the skill act on injected instructions, please do not open a public issue. Email connect@bishoplogic.com with the steps to reproduce. We reply within a week.

## What the signed record proves

- Any change, removal, reordering or addition of a step after sealing makes `verify` fail.
- The seal is an Ed25519 signature (RFC 8032) by the key in `~/.bishop-loop/signing.key` on the machine that ran the loop.

## What it does not prove

- That a model provider really ran the model it named. That needs verifiable inference (zero-knowledge proofs or trusted hardware).
- That the steps were logged honestly as they happened: the agent writes the log, so the record is as trustworthy as the agent and the machine that hold the key.
- Anything after someone else gets your signing key. Keep `~/.bishop-loop/signing.key` private.

Secret masking is pattern-based: it catches common key, token, email and card formats, not every possible secret. Rule 2 of the skill (never put secrets in prompts or logs) is the main protection.

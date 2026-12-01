# Holder-authorized renewal fixture

Pass `verify.sh` the absolute paths to matching `rstack`, `breg`, and
`bregctl` binaries with named-role support. Then pass the medical-renewal
preview's `project` directory and a new private work directory. The script
copies the preview's Record types and Actions and starts disposable PostgreSQL
with Docker.

The fixture exercises the served BReg routes with two holders and an officer.
A holder reads a target condition, renews their own licence and retries the same
command. The other licence's condition and write remain protected. The officer's
credential is refused on the holder profile. The other holder verifies that
the refused requests leave both the expiry and target condition unchanged.

The separate holder-functions journey proves the function input and credential
boundary. This fixture reaches BReg directly.

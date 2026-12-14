# Local development email

Support LTU sends invitation links and verification codes through the SMTP
settings in `.env`. The supplied `.env.example` points to the local Mailpit
instance so development messages stay on your machine.

Start Mailpit from the project directory:

```powershell
docker compose up -d mailpit
```

Open the captured inbox at <http://localhost:8025>. SMTP listens on
`localhost:1025` without TLS or authentication, so keep this configuration
local and do not use it for a deployed environment. The Compose ports bind to
the loopback interface to avoid exposing the development inbox to other
machines.

Use test accounts such as `test.student@leedstrinity.ac.uk`,
`test.staff@leedstrinity.ac.uk`, and `test.admin@leedstrinity.ac.uk` while
developing. Mailpit captures these messages; no email is delivered to the
university or to a real recipient. Automated tests replace email delivery with
a test double and do not contact SMTP. A production email provider and its
transport settings remain to be selected separately.

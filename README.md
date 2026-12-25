# Email Inspector

An X-ray machine for email. Drop in an email, or paste a text or chat, and find out whether it's genuine, why, and what to do next.

![A phishing email, half as you'd see it and half X-rayed](docs/screenshot.png)

Slide the bar across the message to compare what you'd see with what's really there: the true sender, where each link goes, hidden text and what's inside attachments. Every reason in the verdict points to the exact place in the email that gave it away.

Emails are read on your own device. Nothing is uploaded, no link is opened and no attachment is run. The one optional exception is live DNS checking, which is off by default and sends only domain names to Cloudflare or Google.

## Emails and messages

A full email, as a file or pasted with its headers, gets every check below. Bare text, such as an SMS, a chat or the words of an email, is judged only on its wording and links. It can be called suspicious or malicious but never cleared, because nothing in it proves who sent it.

## Use it

Needs Node 22 or newer.

```sh
npm install
npm run dev        # web app, at the address it prints
```

`npm run build` puts a static site in `dist/` that works on any web host, and the command-line tool in `dist-cli/`.

```sh
node dist-cli/main.js message.eml
node dist-cli/main.js inbox-folder --csv > triage.csv
node dist-cli/main.js message.eml --live-dns --own-domain example.com --protect "Jane Doe"
node dist-cli/main.js text.txt --message
cat message.eml | node dist-cli/main.js - --json --fail-on suspicious
```

Exit codes: `0` finished, `1` matched `--fail-on`, `2` something went wrong. Run with `--help` for every option.

## What it checks

| Area | Examples |
|---|---|
| Sender checks | SPF, DKIM and DMARC as your mail server reported them. With live DNS, it verifies signatures and evaluates the records itself. Results a sender could have forged aren't trusted. |
| Identity | Look-alike domains, borrowed brand names, misleading display names, replies sent elsewhere, forged mail from your own domain |
| Route | Every server hop, real connecting addresses, delays, encryption, clocks that disagree |
| Links | Text that doesn't match its destination, disguised hosts, short links, redirects, QR codes. Unwraps Outlook, Proofpoint and Google link wrappers. |
| Attachments | Real file type against file name, programs and scripts inside ZIPs, macros, PDFs with code, HTML smuggling, SHA-256 |
| Wording | Pressure, credential requests, payment fraud, gift cards, callback scams, extortion, "new number" and one-time code requests, parcel, prize and job scams, instructions aimed at AI assistants |

Open several emails at once to triage them together. Emails that share a sender, server, link or file are linked. Reports export as Markdown, JSON, CSV or a list of defanged indicators.

## How the verdict works

Each finding adds points, each area is capped, and the total out of 100 sets the verdict. The sensitivity option moves the thresholds. A critical finding, such as a program hidden in a ZIP, is always "Likely malicious".

The rules are written by hand and haven't been measured against a large set of real mail, so treat the score as a guide. "No major warning signs" doesn't mean safe: a hijacked account passes every technical check.

## Limits

- Outlook `.msg` files aren't supported. Export as `.eml` or paste the headers.
- Links and files aren't looked up in reputation services.
- Wording checks cover English only.
- Files inside ZIPs are listed by name, not unpacked.
- DKIM can't be verified once a sender retires the key, which is common for older mail.

## Code

- `src/engine`: all analysis, shared by both front ends, with no browser or Node dependency
- `src/ui`: React web app
- `src/cli`: command-line tool
- `samples`: made-up emails and a text message used by the app and the tests
- `legacy`: the original 2021 Python version

`npm test` runs the tests and `npm run typecheck` checks types.

# Email Inspector

An X-ray machine for email. Drop in an email, or paste a text or chat, and find out whether it's genuine, why, and what to do next.

![The Email Inspector home page](docs/home.webp)

- **Private.** Everything is read on your own device. Nothing is uploaded, no link is opened and no attachment is run.
- **Explained.** Every reason points to the exact place in the email that gave it away.
- **Two ways to use it.** A web app for looking closely, and a command-line tool for folders and scripts.

[Install](#install) | [Use the web app](#use-the-web-app) | [Use the command line](#use-the-command-line) | [What it checks](#what-it-checks) | [How the verdict works](#how-the-verdict-works) | [Troubleshooting](#troubleshooting)

## Install

You need [Node.js](https://nodejs.org) 22.12 or newer, on Windows, macOS or Linux. Run `node -v` to see which version you have.

**1. Get the code**

```sh
git clone https://github.com/TanishqDsharma/EmailInspector.git
cd EmailInspector
```

Without Git, choose **Code** and then **Download ZIP** at the top of this page, unzip it, and open a terminal in that folder.

**2. Install what it needs**

```sh
npm install
```

**3. Start the web app**

```sh
npm run dev
```

Open the address it prints, normally <http://localhost:5173>. Press `Ctrl+C` in the terminal to stop it.

## Use the web app

### 1. Add an email or message

Open **Analyze** and do any of these:

- **Upload** `.eml` files, one or a whole batch. You can also drop them anywhere on the page.
- **Paste a full email**, including its headers.
- **Paste just a message**, such as a text, a chat or the words of an email.

![The Analyze page, with a parcel text pasted in](docs/analyze.webp)

The app works out whether you pasted a full email or just a message, and you can switch it yourself. To try it without an email of your own, open **Home** and choose a sample.

**Use the original email if you can.** Forwarding strips out most of the evidence. To save the original as a file:

| Mail app | How to save it |
|---|---|
| Gmail | Open it, select the three dots, then **Download message** |
| Outlook on the web | Open it, select the three dots, then **Save** and **Download as EML** |
| Apple Mail | Select it, then **File**, **Save As** and **Raw Message Source** |
| Thunderbird | Select it, then **File**, **Save As** and **File** |

### 2. Read the verdict

![The verdict for a phishing email](docs/verdict.webp)

You get a plain answer, the main reasons, what to do next, and a risk score out of 100. The page's color follows the verdict: cool is calm, hot is danger.

### 3. See what gave it away

![A phishing email, half as you'd see it and half X-rayed](docs/xray.webp)

Slide the bar across the email to compare what you'd see with what's really there: the true sender, where each link goes, hidden text and what's inside attachments. Select a reason to see where it was found, or select a mark in the email to see why it matters.

### 4. Look at the details

The tabs under the email hold the full evidence.

| Tab | What it shows |
|---|---|
| Sender checks | SPF, DKIM and DMARC results, and every address involved |
| Route | Each server the email passed through, with times, delays and encryption |
| Links | Where every link really goes, with the risky ones flagged |
| Files | Real file types, what's inside ZIPs, and SHA-256 fingerprints |
| Original | A safe preview, the text, or the HTML source |
| Headers | Every header, with search |
| Export | Markdown, JSON or CSV, and a list of indicators that's safe to share |

| Links | Route |
|---|---|
| ![The Links tab](docs/links.webp) | ![The Route tab](docs/route.webp) |

Open several emails to triage them together. Any that share a sender, server, link or file are linked to each other.

### Check a text or chat

![The verdict for a fake parcel text](docs/message.webp)

Bare text is judged only on its wording and links. It can be called suspicious or malicious but never cleared, because nothing in it proves who sent it.

### Options

![The Options panel](docs/options.webp)

- **Sensitivity** sets how much evidence it takes to raise an alarm.
- **Live DNS checks** verify the sender against DNS instead of relying on the results written in the email. This is off by default. It sends the domain names being checked to Cloudflare or Google, but never the email.
- **Your organisation** takes your domains and the people likely to be impersonated, so forged and look-alike versions stand out.

Your options are remembered on your device. Emails never are: they're gone when you close the tab.

### On a phone, or in light colors

![The app on a phone: the home page, a verdict and an X-ray](docs/phone.webp)

The sun button switches to the light theme.

![The home page in the light theme](docs/light.webp)

### Put it on a website

```sh
npm run build
npm run preview    # try the result, normally at http://localhost:4173
```

This puts a static site in `dist/`. Copy that folder to any web host. It needs no server code, and the page only allows itself to contact its own site and the two DNS providers.

## Use the command line

Build it once, after `npm install`:

```sh
npm run build
```

Then give it an email:

```sh
node dist-cli/main.js samples/invoice-malware.eml
```

![The report for a fake invoice, in a terminal](docs/cli.webp)

More examples:

```sh
# Every .eml file in a folder, one line each, for a spreadsheet
node dist-cli/main.js inbox-folder --csv > triage.csv

# A text or chat saved as a file
node dist-cli/main.js samples/new-number.txt --message

# Check against DNS now, and watch for your own domain and people
node dist-cli/main.js message.eml --live-dns --own-domain example.com --protect "Jane Doe"

# In a script: read from a pipe, and exit with 1 if it's suspicious or worse
cat message.eml | node dist-cli/main.js - --json --fail-on suspicious
```

For a shorter command, run `npm link` once. After that, `email-inspector message.eml` works from any folder.

| Option | What it does |
|---|---|
| `--json`, `--md`, `--csv` | Output as JSON, Markdown, or one CSV line per email |
| `--iocs` | Output only the indicators, made safe to share |
| `--sensitivity <level>` | `relaxed`, `balanced` (default) or `strict` |
| `--message` | Treat the input as bare text, such as an SMS or chat |
| `--live-dns` | Check SPF, DKIM and DMARC against DNS now |
| `--dns <provider>` | `cloudflare` (default) or `google` |
| `--own-domain <domain>` | A domain you own. Repeat for more. |
| `--protect <name>` | A person likely to be impersonated. Repeat for more. |
| `--trusted-server <name>` | The name your mail server uses in `Authentication-Results` |
| `--fail-on <level>` | Exit with 1 at this level or worse: `suspicious` or `dangerous` |
| `--help` | Show all of this |

Exit codes: `0` finished, `1` matched `--fail-on`, `2` something went wrong.

## What it checks

| Area | Examples |
|---|---|
| Sender checks | SPF, DKIM and DMARC as your mail server reported them. With live DNS, it verifies signatures and evaluates the records itself. Results a sender could have forged aren't trusted. |
| Identity | Look-alike domains, borrowed brand names, misleading display names, replies sent elsewhere, forged mail from your own domain |
| Route | Every server hop, real connecting addresses, delays, encryption, clocks that disagree |
| Links | Text that doesn't match its destination, disguised hosts, short links, redirects, QR codes. Unwraps Outlook, Proofpoint and Google link wrappers. |
| Attachments | Real file type against file name, programs and scripts inside ZIPs, macros, PDFs with code, HTML smuggling, SHA-256 |
| Wording | Pressure, credential requests, payment fraud, gift cards, callback scams, extortion, "new number" and one-time code requests, parcel, prize and job scams, instructions aimed at AI assistants |

## How the verdict works

Each finding adds points, each area is capped, and the total out of 100 sets the verdict. Sensitivity moves the thresholds:

| Sensitivity | Suspicious from | Likely malicious from | For bare messages |
|---|---|---|---|
| Relaxed | 35 | 75 | 56 |
| Balanced | 25 | 60 | 45 |
| Strict | 14 | 45 | 34 |

The last column is where a bare message counts as likely malicious. It's lower because only wording and links can score. A critical finding, such as a program hidden in a ZIP, is always "Likely malicious".

The rules are written by hand and haven't been measured against a large set of real mail, so treat the score as a guide. "No major warning signs" doesn't mean safe: a hijacked account passes every technical check.

## Limits

- Outlook `.msg` files aren't supported. Export as `.eml` or paste the headers.
- Links and files aren't looked up in reputation services.
- Wording checks cover English only.
- Files inside ZIPs are listed by name, not unpacked.
- DKIM can't be verified once a sender retires the key, which is common for older mail.

## Troubleshooting

**`npm install` or `npm run dev` complains about the Node version.** Run `node -v`. If it's older than 22.12, install the current version from [nodejs.org](https://nodejs.org) and open a new terminal.

**Windows says "running scripts is disabled on this system".** PowerShell is blocking npm's script. Use Command Prompt instead, or type `npm.cmd` in place of `npm`.

**The page is blank after opening `dist/index.html` directly.** Browsers block apps opened as a file. Use `npm run preview`, or put the folder on a web host.

**"No email headers found" or "There are no email headers in this text".** Only the words were pasted. Paste the original with its headers, or choose **Just a message** (`--message` on the command line).

**`Cannot find module` for `dist-cli/main.js`.** Run `npm run build` first.

## Code

- `src/engine`: all analysis, shared by both front ends, with no browser or Node dependency
- `src/ui`: React web app
- `src/cli`: command-line tool
- `samples`: made-up emails and a text message used by the app and the tests
- `docs`: the pictures on this page
- `legacy`: the original 2021 Python version

`npm test` runs the tests and `npm run typecheck` checks types.

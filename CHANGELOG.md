# Changelog

## Unreleased
### Security and speed
- **`javascript:` and `data:` links can't be opened from Tripwire's warning.** Clicking "open anyway" on such a link used to fall back to opening it from the webmail page, where a `javascript:` link would run inside the mail site. The warning now explains it isn't a web address and offers only "Go back to safety"; the content script and background worker both refuse anything but `http`/`https`.
- **QR-code images are fetched more carefully.** Only `http`/`https` images, never addresses on the computer or the home network (localhost, 192.168.x, 10.x...), cookies only for Google's mail and image hosts, and large files are skipped before downloading.
- **Server:** threat-list and layout-rule downloads are capped at 25 MB before their signatures are checked.
- **Faster checks:** about 45% less time per email (brand look-alike combinations and keyword patterns are built once instead of for every email). The content script's caches now have size limits, so a webmail tab left open for days doesn't keep growing.

### Inbox Expedition (new)
- A trail game, opened with **Play the game** in the popup. Pick a role and a pace, then lead a mail cart past 11 stops (Password Pass, Look-alike Lake, Link River, Gift Card Gulch...) to Secure Harbor. Each stop asks a cybersecurity question about what Tripwire checks for, with an explanation either way. Wrong answers cost trust unless you carry a 2FA security key; forts sell supplies; random events help or hurt. 36 questions, shuffled each time; your best score is kept on this computer only. Runs entirely in the extension, with no network access.
- **"Spot the red flags" email challenges.** 10 questions show a whole email (sender, subject, body, links and attachments) and ask you to click everything suspicious: a look-alike domain, pressure wording, a lying link, a `.pdf.html` attachment, gift-card requests... Harmless parts can be clicked too, and explain why they're fine. Pointing at a link shows where it really goes, like hovering in a real inbox. Find every red flag with at most one mistake to get it right; anything missed is revealed with an explanation.
- A faint background of falling green 1s and 0s behind the game (still, for people who turn on reduced motion; paused while the tab is hidden).
- The popup's colour legend now matches the current red and yellow rules.

### Red and yellow
- **Red for direct requests.** An email that asks you to send a password, security code or personal details (an SSN, card or bank number, date of birth...) is now red, even when no threat list knows the sender. So is an email telling you to send money, gift cards or cryptocurrency, unless it comes from someone you trust, a brand address that passed authentication, or someone you've emailed with before. Warnings such as "we will never ask for your password" don't count.
- **Look-alike company addresses are red.** A sender address that misspells the company the email names (`support@menrds.com` from "Menards", `billing@hartwe1llumber.com` from "Hartwell Lumber") is flagged even for companies Tripwire has never heard of. Look-alikes of known brands and of people you email with are now red too. 18 more brands were added to the built-in list (The Home Depot, Lowe's, Menards, Target, Costco, Best Buy, Verizon, AT&T, T-Mobile, Xfinity, Instagram, WhatsApp, TikTok, Norton, McAfee, Hulu, Disney+).
- **"Not sure this is the official address."** When the sender's domain contains the company's full name plus something else (`hartwelllumbermail.com` for "Hartwell Lumber"), Tripwire can't tell if it's real, so the email is yellow and the Summary says so, with an **I know this sender** button. Clicking it remembers the domain on this device (listed in the popup under "Sender addresses you know", where it can be removed) and re-checks the email. Later emails from that domain are no longer questioned about who sent them, but their contents (requests for passwords, links, attachments...) are still checked in full.
- **Apple's Hide My Email relay** (`…@privaterelay.appleid.com`) is no longer marked red as a "fake Apple address". It's treated like a personal mail account: the address itself isn't a warning sign, but what the email says is still checked, and a relay address calling itself "Apple" is still flagged. `appleid.com` is now listed as one of Apple's own domains.
- **Red for strong signs of a scam.** Emails whose warning signs add up to a score below 35 (what used to be the yellow "Very suspicious") are now red. Yellow is kept for milder warning signs.

### Detection fixes (each of these emails used to pass as safe)
- **Forged sender passed as verified.** Comments in `Authentication-Results`, such as Gmail's copy of an upstream ARC seal (`arc=pass (… dmarc=pass …)`), were read as real results. A forged PayPal email with `dmarc=fail` could count as a proven PayPal address. Comments are now ignored.
- **Links behind Proofpoint URL Defense** (`urldefense.com` v1/v2/v3) were never checked, because every link looked like a harmless urldefense link. They're now unwrapped. LinkedIn `/redir/redirect`, YouTube `/redirect` and `l.instagram.com` links are unwrapped as well.
- **Phishing on Google Sites, Docs and Forms.** `google.com` was on the tracking-service list, so "link says paypal.com but goes to sites.google.com" was never flagged.
- **Curly apostrophes and invisible characters** (`I’m in a meeting`, `You’ve won`, `pass​word`) stopped the wording checks from matching.
- **Look-alike links in international characters** (`xn--pple-43d.com`, shown as "аpple.com") are now recognised as fake Apple sites, not just "unusual characters".
- **UPS, IRS, DHL and AWS** were skipped in "pretends to be from" checks because the names are only 3 letters. They now count when written in capitals.
- **Display names** "Microsoft Outlook", "Apple iCloud" and names with Cyrillic look-alike letters ("PаyPal") now count as brand claims.
- **QR codes** holding a bare domain (`evil.example`, no `https://` or path) are now checked.
- **Attachments:** OneNote (`.one`), Excel add-ins (`.xll`), `.iqy`, `.slk`, `.appref-ms`, `.library-ms`, `.search-ms` and similar delivery formats are now flagged as programs.
- 22 regression tests added (`test/cases.js`).

## 1.4.1 (2026-11-20)
- **Fix: sender authentication on live Gmail.** Gmail keeps the message ID one level above where Tripwire looked, so "Show original" was never fetched, and real brand mail showed "not verified" instead of "✓ verified". Found by checking Tripwire on a real Gmail account. The headers are now also read as plain text, which works with Gmail's Trusted Types security policy.
- **Browser tests** (`npm run test:e2e`, the `browser` job in CI): the extension is loaded into Chrome for Testing and checked on fake Gmail, Outlook and Yahoo pages, including a simulated Gmail redesign recovered by updated layout rules.
- **Store preparation:** screenshots and a promo tile generated from the real extension (`npm run store:assets`, in `store/`). Store packages no longer include the local demo-file permission. The Firefox add-on ID is `tripwire@sparkv2.com`.

## 1.4.0 (2026-11-19)
- **Reply-chain hijack detection.**
  - In Gmail conversations, a reply from a different company than the earlier messages is flagged, strongly when it's a look-alike address.
  - Anywhere, a new address that's a near-copy of a domain or address you regularly hear from is flagged, using fingerprints only.
  - Fake "Re:" subjects from strangers are flagged.
- **Payment-change alerts.**
  - Detects requests to send money to a new account, scored separately because that scam's wording is often calm.
  - Recognises IBANs, US routing numbers and UK sort codes by their checksums.
  - Warns strongly when a known supplier's bank details differ from the ones they sent before.
  - Gives specific advice to confirm by phone first.
- **"Show me".** Each reason in the banner can scroll to and highlight the exact part of the email it's about.
- **Webmail layout fixes without a new release.**
  - Every site-specific selector now lives in `data/selectors.json`, the webmail layout rules.
  - A change pushed to `main` is signed by GitHub Actions, mirrored by the Tripwire server, and verified by the extension, which picks it up at its next update.
  - When the health check notices a site has broken, the extension looks for a fix immediately.
  - Updated selectors are tried first and the built-in ones second, so a bad update can't make detection worse.
- A practice lesson about invoice fraud.

## 1.3.1 (2026-11-18): security hardening
- **Signed threat list.** GitHub Actions builds and signs the list every 6 hours. The server and the extension only accept it with a valid Ed25519 signature, a matching checksum, and a date that is newer than the current list and less than 3 days old. The signing key never touches the server.
- **The extension never flags protected sites** (brands, free mail, trackers, shared platforms) as a whole, even if a downloaded list includes them.
- **Community reports are harder to fake.** IPv6 reporters are grouped by /32 instead of /48, a domain's first report must be a day old before it's published, and the store is capped at 500,000 reports. An admin tool (`server/tripwire-admin.mjs`) can check, suppress and restore domains.
- **Server network isolation.** The server can no longer open connections into the home network. `cloudflared` runs as an unprivileged, sandboxed user that can't reach private addresses either.
- GitHub Actions are pinned to exact commits.

## 1.3.0 (2026-11-18)
- **Tripwire server** at `tripwire.sparkv2.com` (see `server/`). Live list updates now download one compact file from the server, which rebuilds it from the public feeds every 6 hours. If the server is down, the extension downloads the feeds directly, as before.
- **Community reports.** An opt-in setting, **Share my reports anonymously**, sends a SHA-256 fingerprint of a reported scam domain, and nothing else. Domains reported from 3 or more different networks get a yellow warning for every Tripwire user. They're never shown as a confirmed (red) scam.
- **Fix:** live feed updates no longer crash on very large lists (a stack overflow when merging more than 100,000 entries).
- The privacy policy has been updated to describe the server.

## 1.2.0 (2026-11-18)

### Detection
- **Sender authentication.** On Gmail, Tripwire reads the message's own `Authentication-Results` header (through Gmail's "Show original", on the device). A brand address only counts as real ("✓ verified PayPal address") when DMARC passes. A brand address that *fails* DMARC is flagged as forged. On other providers, where headers aren't available, a matching brand address gets less trust than a proven one.
- **QR codes.** Images in an email are decoded on the device (jsQR), and any web address inside is checked like a normal link, including against the known-threat lists.
- **Attachments.** Tripwire reads the attachment list the webmail page shows and flags double extensions (`invoice.pdf.html`), programs, disk images, macro documents, password-locked archives and reversed (RTLO) names. On Gmail, HTML attachments are opened as text, on the device, to look for login forms and hidden redirects.
- **Sender history.** "First email from this sender" and "familiar name, new address", the classic CEO and vendor fraud pattern. Only salted hashes are stored, on the device.
- **On-device AI (optional, off by default).** Chrome's built-in model (Gemini Nano) judges the intent of opened emails in any language and writes the summary. It can nudge the score to yellow, never to red.
- **Shortened links** (bit.ly and others) are followed one redirect at a time when you click them, and judged by where they really lead. The destination page is never opened.

### Protection beyond the inbox
- **Page guard (optional).** On pages you open, Tripwire blocks known scam and malware sites, and warns when a lookalike page, or a page opened from a risky email, asks for a password.
- **Password alert (optional).** Tripwire warns when you type your Google, Microsoft or Yahoo password on another site. It stores only a 4-byte fragment of a slow salted hash.

### Fixes
- The summary banner no longer appears on emails you're **writing** (new message, reply, forward). It used to show up in Outlook's compose box, which is also labelled "Message body".

### Engineering
- **Narrower permissions.** The content script runs only on known webmail sites instead of `<all_urls>`. Other sites are enabled one at a time from the popup, using Chrome's permission prompt. The page guard asks for all-sites access only when you turn it on.
- **Compact threat list:** 4.2 MB of JSON became a 1.5 MB sorted array of 53-bit hashes. It loads without parsing JSON or building a 193k-entry map.
- **Health check:** when a known webmail page shows an inbox but Tripwire finds no rows for a while, the toolbar icon shows a "!" and the popup explains that detection may be off.
- **Tests run anywhere:** `npm test` (Node's built-in test runner, no dependencies) runs on GitHub Actions. The in-browser test page uses the same cases.
- **Node build script** (`tools/build-threat-intel.mjs`) replaces the PowerShell one. A weekly GitHub Action rebuilds the list and opens a pull request.
- **Packaging** for Chrome, Edge and Firefox: `npm run package`.
- Practice mode: "spot the red flag" lessons built on the real analyzer.
- Added LICENSE (MIT), this changelog, STORE_LISTING.md and a privacy policy (PRIVACY.md).

## 1.1.0
- Threat-intelligence list compiled from OpenPhish, phishing-filter, CERT Polska, URLhaus, Feodo Tracker, botnet-filter and C2IntelFeeds. Live updates every 12 hours.

## 1.0.0
- First release: inbox highlighting, safety score, plain-language reasons, link warnings, report and trust lists.

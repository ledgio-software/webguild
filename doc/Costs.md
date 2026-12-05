# WebGuild: cost sheet

Draft, Dec 2026. **Every price below is an estimate to confirm on the supplier's own
pricing page before setting our prices.** Fill in the "Confirmed" column as you check.

## Fixed monthly costs

| Item | What for | Estimate | Confirmed |
|---|---|---|---|
| App server (2 vCPU, 4 GB) | Web app and worker | $5–10 / month (Hetzner, DigitalOcean, Contabo) | |
| Database | PostgreSQL, daily backups | $0 on the same server at first; $15–25 managed later | |
| Backups storage | Off-site database backups | $1–5 / month | |
| Email sending | Alerts, sign-up, weekly summaries | Free tier first (e.g. Brevo 300/day); then about $0.10 per 1,000 (Amazon SES) | |
| Domain | webguild.… | $10–20 / year | |
| Code-signing certificate | Windows installer passes SmartScreen | $200–400 / year | |
| Google Web Risk API | Malware and phishing list check per site | Free tier for a monthly number of lookups, then paid per 1,000: check the current limits on Google Cloud's pricing page | |
| Monitoring of our own service | Uptime of WebGuild itself | $0 (free tiers) | |

## Costs per customer

| Item | Estimate | Notes |
|---|---|---|
| Paystack fee | About 1.95% of each local payment (card or Mobile Money) | Check the Ghana rate and the cap; international cards cost more |
| WhatsApp message | A few US cents or less per message, by country and message type | Meta charges per template message; check the rate for Ghana ("utility" and "authentication"). Our daily cap per account is `WEBGUILD_WHATSAPP_DAILY_LIMIT` (50) |
| Server load | Small: one free site costs one uptime check per 15 minutes and one scan per week | Measure on the real server after launch |
| Email | Well under 1 cedi per customer per month | A few alerts and a weekly summary |

## Working it out

For each plan, per month:

```
cost = (server + database + email) / number of accounts
     + WhatsApp messages × price per message
     + payment × Paystack fee
margin = price − cost
```

Questions to answer before launch:

1. **What does one free account cost us?** Free accounts have no WhatsApp and no payments,
   so mostly server time and email. This decides how many free accounts we can carry.
2. **Is Pro still profitable for a customer who uses WhatsApp a lot?** At the daily cap of 50
   messages, a month could be 1,500 messages: check this against the Pro price.
3. **Prepaid discount:** 12 months for the price of 10 costs us 2 months of revenue but
   saves 11 Paystack transactions and reminder work.

## Current prices (to test)

Set in the server's settings (`WEBGUILD_PRICE_PRO_GHS`, `WEBGUILD_PRICE_AGENCY_GHS`), and the
same amounts must be set on the Paystack plans used for monthly card payments.

| Plan | Per month | 12 months prepaid |
|---|---|---|
| Pro | GHS 150 | GHS 1,500 |
| Agency | GHS 750 | GHS 7,500 |

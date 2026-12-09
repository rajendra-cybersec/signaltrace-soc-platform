# SignalTrace

**SOC investigation and threat detection lab** built with TypeScript, React, and Express. Import logs, inspect the evidence behind an alert, and document your investigation in a case. The dashboard includes an offline, rule-based investigation assistant and supports optional hosted language models.

## Run locally

Use Node.js 22 or newer and npm.

```bash
npm ci
npm run build
npm start
```

Open [http://127.0.0.1:4000](http://127.0.0.1:4000). Use `npm run dev` during development to rebuild the frontend and restart the API as files change. Set `PORT` to change the default port.

## Try an investigation

1. **Start with the built-in sample.** SignalTrace loads it at startup. In **Ingest Logs**, you can also pick a sample, upload a log file, paste logs, or select a local file or directory.
2. **Review the authentication alerts.** Compare the source IP, account, timestamps, and evidence for the failed attempts with any later successful login. A correlated login is a lead. Check whether the user and activity were expected before deciding how to classify the case.
3. **Open Cases.** Review related alerts and the timeline. Update the case status, check off applicable playbook steps, and add a note explaining what you verified and what remains open.
4. **Generate an investigation briefing.** The offline assistant uses the telemetry and predefined logic. For a hosted model, select a provider in **Configure AI Provider** or set the relevant environment variables before starting the app.
5. **Export your findings.** Use the dashboard export to save Markdown, CSV, or JSON. For live monitoring, choose the watch option under **Ingest Logs** and point it at a local file that receives appended log entries.

### Practice with the bundled incident

In **Ingest Logs**, upload `samples/incident.log` and leave the replace option selected so the bundled startup sample does not affect your counts. Open the alert for a successful SSH login after repeated failures. Expand **Matching Raw Log Evidence** and identify the successful login for `deploy` at 10:02:30 UTC. Compare it with the preceding failures from the same IP.

In **Cases**, mark the related case `INVESTIGATING` and add a note such as: “A successful login followed repeated failures from the same source. Verify whether the source and login were expected with the account owner.” Generate an investigation briefing and compare it with the raw evidence. Export Markdown to save a copy of your findings.

### Troubleshooting

| Symptom | What to check |
| --- | --- |
| The dashboard does not open | Run `npm run build`, then start the server and open the address printed in the terminal. |
| Port 4000 is already in use | Set `PORT` to an available port, start the server again, and use the printed address. |
| An imported file produces no alerts | Check whether normalized events appeared and whether enough matching events fall within the rule's time window. |
| The hosted AI provider is unavailable | Select the local copilot to continue the demo without a key. |

## How detection works

1. The parser normalizes SSH and syslog lines, UFW firewall logs, web access logs, and line-delimited JSON such as Windows Security events.
2. The detector sorts events by timestamp and groups activity by source IP. For example, five failed authentication events from one IP in five minutes can trigger the default brute-force rule. Separate rules flag patterns such as failures across several usernames, a subsequent successful login, web probes, and firewall bursts.
3. Related alerts feed the case view, IP risk scores, and timeline. Custom IOC rules can match IPs, usernames, and text in ingested events. The server streams updated snapshots to the dashboard as logs arrive.

The API uses in-memory storage. Restarting it reloads the sample and resets imported events, cases, notes, and settings. Export your investigation before restarting. The service listens on loopback and is designed for a single-user local lab. A hosted AI provider receives telemetry from the investigation, so use synthetic or scrubbed logs with that option.

## CLI and tests

```bash
npm run scan -- samples/incident.log
npm run scan -- samples/incident.log --format md --out report.md
npm test
```

Optional model settings are `GEMINI_API_KEY` and `GEMINI_MODEL`, or `OPENAI_API_KEY`, `OPENAI_MODEL`, and `OPENAI_BASE_URL`. The offline assistant works without these values.

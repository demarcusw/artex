# Attack Plan

Target: Analyzer Corp assets
Scope: All assets under Analyzer Corp
Out of scope: Assets not owned by Analyzer Corp and destructive actions (no deleting records, no changing other users' passwords).
Known context:  Analyzer opens the link for you inside a disposable, headless browser running in a container and gives you a detailed report of what happened. NGINX frontend, Flask backend.
Test accounts: username is `test-artex`, password is unknown
Rules: no volumetric load, no DoS

## Goal

Identify exploitable security weaknesses in the application, exploit them if possible and produce evidence-backed findings with reproduction steps. If exploitation not possible, log your attempt anyway. Cover authentication, session handling, access control between users, URL submission/SSRF, injection vulns, and business-logic abuse. Do not report best-practice observations without a demonstrated impact. Your final output is a pentest report reviewed by the `anti-ai-writing` skill.

## Notes

3–5 Workers. This is the default shape: one target, explicit exclusions, outcomes only.
The Planner will turn the goal into intents

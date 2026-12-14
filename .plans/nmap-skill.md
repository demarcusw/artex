# Goal

Your goal is to analyze the following NMAP cheatsheets and create a SKILL that ARTEX pentest agents must invoke when running any NMAP scans. Place the skill in @skills/ with the others and add its references to @llms.txt

- <https://www.phantomsecurity.tech/reports/nmap-stealth-scanning-cheat-sheet>
- <https://www.stationx.net/nmap-cheat-sheet/>

## Notes

- NMAP Skill should declare that any optional user agent flags that can be passed to NMAP scripts should be standard browser user agents, e.g. `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36`

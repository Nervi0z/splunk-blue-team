# Contributing

Contributions are welcome: new detection queries, improved SPL, additional threat hunting scenarios, corrections, and broken links.

---

## Ways to contribute

- **New detection query:** Open an [issue](https://github.com/Nervi0z/splunk-basico/issues/new?template=add-query.md) with the SPL, the attack scenario it detects, and what it looks for
- **Correction:** Wrong field name, outdated EventCode, incorrect syntax — submit a pull request directly
- **New scenario:** Open an issue to discuss scope before writing
- **Typos and formatting:** Small fixes as pull requests without an issue

---

## Submitting a pull request

1. Fork the repository
2. Clone your fork:
   ```bash
   git clone https://github.com/YOUR_USERNAME/splunk-basico.git
   ```
3. Create a descriptive branch:
   ```bash
   git checkout -b add-dns-beaconing-detection
   git checkout -b fix-eventcode-4625-filter
   ```
4. Edit `README.md`
5. Commit with [Conventional Commits](https://www.conventionalcommits.org/) prefixes:
   ```bash
   git commit -m "feat: add DNS beaconing detection query"
   git commit -m "fix: correct Account_Name filter for machine accounts"
   ```
6. Push and open a pull request against `main`

---

## Quality criteria

- SPL must be tested and functional — no theoretical queries
- Every query must have a clear attack scenario it detects
- Use `index="example"` or `index="security"` as placeholders — not production-specific index names
- Include a comment explaining what thresholds mean and why
- No emojis

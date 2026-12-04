# backend/data

`tranco_top100k.csv` holds the top 100,000 domains from the Tranco list
ZJ8PG (generated 28 October 2026), used by `backend/reputation.py` to
lower the risk score of popular registered domains.

Format: CSV with a `domain,rank` header.

Regenerate with:

```bash
python scripts/fetch_tranco.py
```

The script downloads https://tranco-list.eu/download/ZJ8PG/100000,
checks its sha256 and converts Tranco's `rank,domain` rows into this
format. The Vercel build command runs it too, so the file is rebuilt if
missing.

Source: Le Pochat et al., "Tranco: A Research-Oriented Top Sites Ranking
Hardened Against Manipulation", NDSS 2019. https://tranco-list.eu

# DataVuln

Base CVE pré-construite (SQLite) depuis l'API NVD, publiée chaque nuit, pour une recherche de CVE hors ligne par [reconflow](https://github.com/WhiteRoseLK/reconflow) : pas de quota NVD, pas de limite de pagination, pas besoin d'Internet une fois la base téléchargée.

Seules les CVE avec des configurations CPE sont gardées (les CVE rejetées sont ignorées). Les tables et colonnes sont décrites dans [SCHEMA.md](SCHEMA.md).

## Télécharger la dernière base

Chaque nuit, un workflow publie une release `db-AAAA-MM-JJ` marquée **latest**, avec `cve.db.xz` et `cve.db.xz.sha256`. Les releases de plus de 7 jours sont supprimées. La dernière base est toujours à la même adresse :

```sh
base=https://github.com/WhiteRoseLK/DataVuln/releases/latest/download
curl -LO "$base/cve.db.xz" -LO "$base/cve.db.xz.sha256"
sha256sum -c cve.db.xz.sha256   # macOS : shasum -a 256 -c cve.db.xz.sha256
xz -d cve.db.xz                 # → cve.db
```

La provenance de `cve.db.xz` est attestée : `gh attestation verify cve.db.xz -R WhiteRoseLK/DataVuln`.

## Construire en local

Python 3.10+, bibliothèque standard uniquement :

```sh
python build_cvedb.py -o cve.db                 # base complète (≈ 30 min sans clé)
python build_cvedb.py -o cve.db --max-pages 1   # essai rapide : 2 000 CVE
```

Une clé NVD (facultative) accélère la construction : `export NVD_API_KEY=...`. Sans clé, le script attend 6 s entre deux requêtes pour respecter le quota public.

Tests : `pip install pytest && python -m pytest`.

## Mention NVD

This product uses the NVD API but is not endorsed or certified by the NVD.

# Schéma de `cve.db`

Base SQLite construite par `build_cvedb.py`. Elle ne contient pour l'instant que des données NVD.

## `meta(key TEXT PRIMARY KEY, value TEXT)`

| clé | valeur |
|---|---|
| `built_at` | date de construction, ISO 8601 UTC (ex. `2026-12-05T03:40:12Z`) |
| `sources` | sources incluses, séparées par des virgules (actuellement `nvd`) |
| `cve_count` | nombre de lignes de la table `cve` |

## `cve`

| colonne | type | contenu |
|---|---|---|
| `id` | TEXT PRIMARY KEY | identifiant, ex. `CVE-2021-23017` |
| `score` | REAL | score de base CVSS v3.1, sinon v3.0, sinon v2 (métrique `Primary` de préférence) ; NULL si absent |
| `severity` | TEXT | sévérité correspondante (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) ; vide si absente |
| `descr` | TEXT | description anglaise tronquée à 160 caractères |
| `configs` | BLOB | configurations CPE en JSON compact compressé zlib (voir ci-dessous) |
| `kev` | INTEGER | 0/1 : présente dans le catalogue CISA KEV ; NULL pour l'instant |
| `epss` | REAL | score EPSS ; NULL pour l'instant |

Seules les CVE qui ont des configurations CPE sont présentes ; les CVE au statut `Rejected` sont ignorées.

`configs` décompressé (`json.loads(zlib.decompress(configs))`) :

```json
[{"operator": "AND",
  "nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                           "vulnerable": true, "versionEndExcluding": "9.3"}]}]}]
```

`operator` peut valoir `null`. Chaque entrée de `cpeMatch` ne garde que `criteria`, `vulnerable`, `versionStartIncluding`, `versionStartExcluding`, `versionEndIncluding`, `versionEndExcluding` (les champs de version sont absents s'ils ne s'appliquent pas).

## `cpe(product TEXT, cve_id TEXT, source TEXT NOT NULL)`

Un produit affecté par CVE : `product` = `vendor:product` (champs 3 et 4 du CPE 2.3, ex. `f5:nginx_open_source`), `source` = source qui le déclare (actuellement `nvd`). Index `cpe_product` sur `product`.

## `exploits(cve_id TEXT, source TEXT, ref TEXT)`

Exploits publics connus pour une CVE. Vide pour l'instant. Index `exploits_cve_id` sur `cve_id`.

## Sources ultérieures

`kev`, `epss`, `exploits` et les valeurs de `cpe.source` autres que `nvd` seront remplies par des sources ajoutées plus tard. Un consommateur doit tolérer des valeurs NULL ou des tables vides.

## Exemple

```sql
SELECT c.id, c.score, c.severity, c.descr
FROM cpe p JOIN cve c ON c.id = p.cve_id
WHERE p.product = 'openbsd:openssh'
ORDER BY c.score DESC;
```

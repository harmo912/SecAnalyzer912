# SecAnalyzer912

Audit de sécurité web depuis le terminal : OSINT, TLS, en-têtes HTTP, cookies, technologies, indices de vulnérabilités et panneaux d'administration.

## Installation

```bash
git clone https://github.com/harmo912/SecAnalyzer912.git
cd SecAnalyzer912
npm install
sudo npm link
```

## Utilisation

```bash
secanalyzer912 scan example.com
secanalyzer912 scan example.com --html rapport.html -o rapport.json
secanalyzer912 scan 127.0.0.1:8080 --active
```

Sans `--active`, aucun payload n'est envoyé. La recherche de panneaux envoie des requêtes `HEAD` sur plusieurs chemins et ports (désactivable avec `--no-panels`).

L'IP de la cible est envoyée à ipinfo.io. Le domaine est envoyé à VirusTotal et WhoisXML si leurs clés sont définies.

## Historique

```bash
secanalyzer912 history
secanalyzer912 history show <id>
secanalyzer912 history clear
```

Chaque utilisateur a son propre historique, dans `~/.secanalyzer912/history`, lisible par son seul compte (l'administrateur de la machine reste capable d'y accéder). Il n'est envoyé nulle part. `--no-history` désactive l'enregistrement d'un scan.

## Veille en direct

Pour chaque composant dont la version est visible, l'outil interroge la base NVD au moment du scan (cache de 24 h) et signale les failles du catalogue CISA KEV. Seuls le nom du produit et sa version sont envoyés. Une clé gratuite (`NVD_API_KEY`) accélère les requêtes. `--offline` désactive cette veille.

This product uses data from the NVD API but is not endorsed or certified by the NVD.

## Limites

Les résultats « à vérifier » sont des indices, pas des vulnérabilités prouvées. Les failles non publiées, ou touchant un composant sans version visible, ne sont pas détectées.

## Avertissement

N'analyse que des systèmes qui t'appartiennent ou pour lesquels tu as une autorisation écrite.

## Licence

MIT

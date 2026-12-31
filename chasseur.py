#!/usr/bin/env python3
"""Repère les secrets d'un dossier AVANT de l'ouvrir à un agent IA : python3 chasseur.py <dossier> [--ci]
--ci : code de sortie 1 si un secret est trouvé. Écrit secrets.json et rapport.html dans le dossier courant. Ne modifie jamais le dossier analysé."""
import base64, bisect, html, json, os, re, sys
from pathlib import Path

IGNORES = {".git", "node_modules", "vendor"}; CODE = set(".py .js .jsx .ts .tsx .php .java .rb .go .cs .c .cpp .rs .swift .kt".split())
ORDRE = ["critique", "haute", "moyenne"]
CHANGER = "Changer ce mot de passe, le retirer du fichier et le ranger dans un gestionnaire de mots de passe."
TYPES = {  # type : (gravité, quoi faire)
    "clé privée": ("critique", "Créer une nouvelle paire de clés, retirer l'ancienne des serveurs, sortir le fichier du dossier."),
    "clé d'API": ("critique", "Révoquer la clé chez le fournisseur, en créer une autre et la garder hors du dossier."),
    "mot de passe de compte dans une sauvegarde": ("critique", "Sortir la sauvegarde du dossier et imposer un nouveau mot de passe à ces comptes."),
    "mot de passe dans une adresse de connexion": ("critique", CHANGER), "jeton dans une adresse web": ("haute", "Révoquer le jeton et supprimer l'adresse du fichier."),
    "identifiants encodés en base64": ("haute", "Changer ces identifiants : le base64 se décode en une seconde, ce n'est pas une protection."),
    "mot de passe": ("haute", CHANGER), "clé ou jeton dans une configuration": ("haute", "Renouveler cette valeur et la conserver dans un coffre-fort, pas dans un fichier."),
    "clé d'API de test": ("moyenne", "Renouveler la clé de test et la retirer du fichier."), "jeton de session (JWT)": ("moyenne", "Fermer la session concernée et purger le fichier."),
}
PRIVEE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----")
FOURNISSEURS = re.compile(
    r"(?<![\w-])(?:(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_\w{30,}|glpat-[\w-]{20,}"
    r"|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,}|sk-[\w-]{20,}|AIza[\w-]{35}|xox[abprs]-[\w-]{10,}"
    r"|SG\.[\w-]{16,}\.[\w-]{16,}|npm_[A-Za-z0-9]{36})")
URL_MDP = re.compile(r"://[^\s/:@\"']*:([^\s/\"'<>]+)@[\w\[]")
URL_JETON = re.compile(r"(?i)[?&#](?:access_token|refresh_token|token|api_?key|key|secret|password|pwd|sig|signature|auth)=" r"([^&#\s\"'<>]{8,})|(?:hooks\.slack\.com/services/|/webhooks/\d+/|/bot(?=\d+:))([\w/:-]{20,})")
BASE64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{12,512}={0,2}(?![A-Za-z0-9+/=])")
JWT = re.compile(r"eyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{8,}")
MOTS = (r"(?:password|passwd|passphrase|pwd|mdp|mot[_ -]?de[_ -]?passe|(?<![a-z])pass(?![a-z])|secret|token|jeton" r"|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?key|cl[eé][_ -]api|credential)")
# Trois écritures : « clé = valeur » (ou XML), define() de PHP, et la phrase « le mot de passe est … ».
AFFECTATION = re.compile(rf"(?i)(?<![\w.-])(?P<cle>[\w.-]*{MOTS}[\w.-]*)[\"']?\]?\s*"
                         r"(?::\s*(?:str|string)\s*=|=>|:=|=(?!=)|:|>(?=[^\s<]+</))\s*"
                         r"(?:\"(?P<d>[^\"\n]*)\"|'(?P<s>[^'\n]*)'|(?P<n>[^\s\"',;<]+))")
DEFINE = re.compile(rf"(?i)define\(\s*[\"'](?P<cle>\w*{MOTS}\w*)[\"']\s*,\s*(?:\"(?P<d>[^\"]*)\"|'(?P<s>[^']*)')")
PHRASE = re.compile(r"(?i)(?<![a-z])(?:mot de passe|mdp|password|passwd|code d['’]acc[eè]s)(?!\w)[^:=\n]{0,40}?"
                    r"(?::|=|\best\b|\bis\b)\s*(?P<q>[\"'«`“]?)\s*(?P<n>[^\s\"'»`”,;<]{4,})")
EXEMPLE = re.compile(
    r"(?i)^(?:<.*>|\[.*\]|\{.*\}|%\w+%|(?-i:\$[A-Z_]+)|password|passwd|pwd|secret|token|mot_?de_?passe|none|null|nil|true"
    r"|false|undefined|empty|todo|voir|requis|obligatoire|required|optional|optionnel|(?:your|votre|my|mon)[-_].*)$"
    r"|\$\{|\{\{|x{4}|\*{3}|\.\.\.|…|example|exemple|change[-_ ]?me|replace|remplir|placeholder|redacted|dummy|getenv|environ|process\.env")
HACHE = re.compile(r"^(?:\$(?:2[abxy]?|argon2\w*|1|5|6|y|P|H|scrypt)\$|pbkdf2|scrypt:|\{S?SHA\d*\}|\*[0-9A-F]{40}$)")
HEXA = re.compile(r"(?i)^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})$")
PAS_SECRET = re.compile(r"(?i)public|publique|publishable|tokens$|[_.-](?:url|uri|file|path|dir|name|field|label|length" r"|min|max|expiry|expires|ttl|timeout|type|policy|regex|pattern|hint|id|count|limit|endpoint)$")
CHAINE = r"'[^'\\]*(?:\\.[^'\\]*)*'"
LIGNE_SQL = re.compile(rf"\s*\(((?:{CHAINE}|\((?:{CHAINE}|[^()'])*\)|[^()'])*)\)\s*,?")
VALEUR_SQL = re.compile(rf"(?:{CHAINE})+|[^,'\s][^,']*")
COLONNE_MDP = re.compile(r"(?i)(?:pass(?:word|wd)?(?![a-z])|pwd|mdp|mot_?de_?passe)(?!\w*(?:_at|date|expir|chang))")
def reel(v, haches_possibles=False):
    return (len(v) >= 4 and not EXEMPLE.search(v) and not HACHE.match(v) and not v.startswith(("pk_", "ssh-", "http://", "https://")) and not (haches_possibles and HEXA.match(v)))
def decode(v):
    try:
        clair = base64.b64decode(v + "=" * (-len(v) % 4), validate=True).decode("ascii")
    except ValueError: return ""
    m = re.fullmatch(r"[\w.@+-]{2,}:([!-~]{4,})", clair.strip())
    return m[1] if m else ""
def sauvegarde(texte):
    nom = lambda t: t.split(".")[-1].strip('`"').lower()
    liste = lambda cols: [c.strip().strip('`"') for c in cols.split(",")]
    tables = {}
    for m in re.finditer(r"(?is)CREATE TABLE\s+(?:IF NOT EXISTS\s+)?([\w.`\"]+)\s*\((.*?)\n\s*\)", texte):
        tables[nom(m[1])] = [l.split()[0].strip('`",') for l in m[2].splitlines() if l.strip() and l.split()[0].upper() not in ("PRIMARY", "KEY", "UNIQUE", "CONSTRAINT", "FOREIGN")]
    for m in re.finditer(r"(?i)INSERT INTO\s+([\w.`\"]+)\s*(?:\(([^)]*)\))?\s*VALUES", texte):
        cols, pos = liste(m[2]) if m[2] else tables.get(nom(m[1]), []), m.end()
        while rang := LIGNE_SQL.match(texte, pos):
            for col, v in zip(cols, VALEUR_SQL.finditer(texte, *rang.span(1))):
                if COLONNE_MDP.search(col) and v[0].startswith("'"): yield v.start(), v[0][1:-1]
            pos = rang.end()
    for m in re.finditer(r"(?ms)^COPY\s+\S+\s*\(([^)]*)\)\s+FROM\s+stdin;\r?\n(.*?)^\\\.", texte):
        cols, pos = liste(m[1]), m.start(2)
        for rang in m[2].splitlines(True):
            for col, v in zip(cols, rang.rstrip("\r\n").split("\t")):
                if COLONNE_MDP.search(col): yield pos, v
            pos += len(rang)
def analyser(texte, est_code):
    res, vus, sauts = [], {}, [m.start() for m in re.finditer("\n", texte)]
    def noter(n, genre, v):  # seule sortie d'une valeur : toujours masquée
        res.append((n, genre, v[:min(4, len(v) // 2)] + "********")); vus.setdefault(n, []).append(v)
    for pos, v in sauvegarde(texte):
        if reel(v, True): noter(bisect.bisect_left(sauts, pos) + 1, "mot de passe de compte dans une sauvegarde", v)
    lignes = texte.split("\n")
    for n, ligne in enumerate(lignes, 1):
        trouves = []
        debut = PRIVEE.search(ligne)
        if debut and (corps := re.search(r"[A-Za-z0-9+/]{20,}", "\n".join([ligne[debut.end():], *lignes[n:n + 8]]))): trouves.append(("clé privée", corps[0]))
        trouves += [("clé d'API de test" if "_test_" in v else "clé d'API", v) for v in FOURNISSEURS.findall(ligne) if reel(v)]
        trouves += [("mot de passe dans une adresse de connexion", v) for v in URL_MDP.findall(ligne) if reel(v)]
        trouves += [("jeton dans une adresse web", a or b) for a, b in URL_JETON.findall(ligne) if reel(a or b)]
        trouves += [("identifiants encodés en base64", v) for v in BASE64.findall(ligne) if reel(decode(v))]
        for motif in (AFFECTATION, DEFINE, PHRASE):
            for m in motif.finditer(ligne):
                g = m.groupdict()
                v, cle = g.get("d") or g.get("s") or g.get("n") or "", g.get("cle") or "mot de passe"
                if g.get("n") and not g.get("q"):  # valeur sans guillemets
                    if est_code and not re.search(r"#|//|/\*|<!--|^\s*\*", ligne[:m.start()]): continue  # dans du code (hors commentaire), c'est une variable
                    v = v.rstrip(".):}]")
                    if motif is PHRASE and not re.search(r"[\d!@#$%^&*+?~]", v): continue  # « le mot de passe est obligatoire »
                mdp = bool(re.search(r"(?i)pass|pwd|mdp", cle))
                if not PAS_SECRET.search(cle) and reel(v, mdp):
                    trouves.append(("mot de passe" if mdp else "clé ou jeton dans une configuration", v))
        trouves += [("jeton de session (JWT)", v) for v in JWT.findall(ligne)]
        for genre, v in trouves:  # du plus précis au plus général : une valeur n'est comptée qu'une fois
            if not any(v in x or x in v for x in vus.get(n, [])): noter(n, genre, v)
    return res
def en_texte(octets):
    if octets[:2] in (b"\xff\xfe", b"\xfe\xff"): return octets.decode("utf-16", "replace")
    if b"\0" in octets[:8192] or octets.startswith(b"%PDF"): return None
    try: return octets.decode("utf-8-sig")
    except UnicodeDecodeError: return octets.decode("latin-1")
def page(dossier, res, lus, non_lus):
    e = lambda x: html.escape(str(x))
    compte = ", ".join(f"{sum(TYPES[r[2]][0] == g for r in res)} {g}(s)" for g in ORDRE)
    avis = ("N'ouvrez pas ce dossier à un agent IA avant d'avoir traité ces points. Un secret qui a traîné dans un "
            "fichier doit être changé : l'effacer ne suffit pas."
            if res else "Cela ne garantit pas qu'il n'y en a aucun : l'outil ne reconnaît que des formes courantes.")
    blocs = "".join( f'<section class="{TYPES[t][0]}"><b>{TYPES[t][0].upper()}</b><h2>{e(f)}, ligne {n}</h2>'
        f"<p><b>Quoi :</b> {e(t)} ({e(masque)})</p><p><b>Quoi faire :</b> {e(TYPES[t][1])}</p></section>"
        for f, n, t, masque in res)
    sautes = "".join(f"<li>{e(f)} ({e(raison)})</li>" for f, raison in non_lus)
    return f"""<!doctype html><html lang="fr"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Chasseur de secrets</title><style>body{{font:22px/1.5 system-ui,sans-serif;max-width:50em;margin:2em auto;padding:0 1em;color:#111;background:#fff}}
section{{border-left:.6em solid;padding:.3em 1em;margin:1.2em 0;background:#f4f4f4;overflow-wrap:anywhere}}
.critique{{border-color:#b00020}}.haute{{border-color:#d35400}}.moyenne{{border-color:#b8860b}}h2{{font-size:1.1em}}</style>
<h1>{len(res)} secret(s) repéré(s)</h1><p>Dossier : {e(dossier)}<br>{compte}</p><p>{avis}</p>{blocs}
<h2>Ce qui n'a pas été regardé</h2><p>{lus} fichier(s) lu(s). Les dossiers .git, node_modules et vendor sont ignorés
(l'historique .git peut encore contenir d'anciens secrets). Fichiers non lus : {len(non_lus)}.</p><ul>{sautes}</ul></html>"""
def main():
    sys.stdout.reconfigure(errors="replace")
    if sys.argv[2:] not in ([], ["--ci"]) or len(sys.argv) < 2 or not os.path.isdir(sys.argv[1]): sys.exit("Usage : python3 chasseur.py <dossier> [--ci]")
    racine, ici = Path(sys.argv[1]).resolve(), Path.cwd().resolve()
    if racine == ici or racine in ici.parents: sys.exit("Refusé : les rapports seraient écrits dans le dossier analysé. Lancez la commande depuis un autre dossier.")
    res, lus, non_lus = [], 0, []
    refus = lambda err: non_lus.append((os.path.relpath(err.filename, racine), "accès refusé"))
    for base, dossiers, fichiers in os.walk(racine, onerror=refus):
        dossiers[:] = sorted(d for d in dossiers if d not in IGNORES)
        liens = [d for d in dossiers if os.path.islink(os.path.join(base, d))]
        for nom in sorted(fichiers + liens):
            chemin = Path(base, nom)
            rel = chemin.relative_to(racine).as_posix(); texte, raison = None, "lien ou fichier spécial, non suivi"
            if chemin.is_file() and not chemin.is_symlink():
                try: texte, raison = en_texte(chemin.read_bytes()), "binaire"
                except OSError: raison = "accès refusé"
            if texte is None: non_lus.append((rel, raison)); continue
            lus += 1
            res += [(rel, *r) for r in analyser(texte, chemin.suffix.lower() in CODE)]
    res.sort(key=lambda r: (ORDRE.index(TYPES[r[2]][0]), r[0], r[1]))
    liste = [{"fichier": f, "ligne": n, "type": t, "gravite": TYPES[t][0]} for f, n, t, _ in res]
    ecrire = lambda nom, contenu: Path(nom).write_text(contenu, encoding="utf-8", errors="backslashreplace")
    ecrire("secrets.json", json.dumps(liste, ensure_ascii=False, indent=2)); ecrire("rapport.html", page(racine.name, res, lus, non_lus))
    for f, n, t, masque in res: print(f"{TYPES[t][0].upper():9} {f}:{n}  {t}  {masque}")
    print(f"\n{len(res)} secret(s), {lus} fichier(s) lu(s), {len(non_lus)} non lu(s). Voir rapport.html et secrets.json.")
    if res and "--ci" in sys.argv: sys.exit(1)
if __name__ == "__main__": main()

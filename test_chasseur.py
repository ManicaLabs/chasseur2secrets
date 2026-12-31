#!/usr/bin/env python3
"""Crée mini-test/ (valeurs inventées), lance chasseur.py dessus et vérifie le résultat."""
import base64, hashlib, json, subprocess, sys
from pathlib import Path

ICI = Path(__file__).resolve().parent
TEST = ICI / "mini-test"
BASIC = base64.b64encode(b"admin:Citron#2031").decode()
LIVE, ESSAI = "sk_" "live_51FauxFauxFaux000111", "sk_" "test_9fausseCle12345678"  # découpées : pas d'alerte GitHub
PEM = "MIIEfauxfauxfauxfauxfaux0123456789"
FICHIERS = {
    ".env": f"# configuration\nDB_PASSWORD=Tournesol!42\nAPI_KEY={LIVE}\nSTRIPE={ESSAI}\n"
            "STRIPE_PUBLIC_KEY=pk_" "live_51PasUnSecret000\nADMIN_PASSWORD=changeme\nSMTP_PASS=${SMTP_PASS}\n",
    "docs/notes.md": "# Accès\nLe mot de passe du wifi invité est Girafe2031!\nLe mot de passe est obligatoire.\n"
                     "Version : commit 3f9c2a7b1d4e5f60718293a4b5c6d7e8f9012345\napi_key=<votre_clé>\n",
    "journaux/app.log": "GET https://api.test.invalid/v1?token=faux9Jeton8Url7Abc 200\n"
                        f"Authorization: Basic {BASIC}\nconnexion postgres://app:Brouillard9@db.local/crm\n",
    "sauvegarde.sql": "CREATE TABLE `users` (\n  `id` int,\n  `email` varchar(100),\n  `password` varchar(255)\n);\n"
                      "INSERT INTO `users` VALUES (1,'a@test.invalid','Marmotte2031'),(2,'b@test.invalid','$2b$12$fauxhachage');\n"
                      "COPY public.comptes (id, mot_de_passe) FROM stdin;\n1\tPingouin77\n2\t5f4dcc3b5aa765d61d8327deb882cf99\n\\.\n",
    "src/app.py": 'password = request.form["password"]\nSECRET_KEY = "f3a9c1e07b2d4856a1c9e3f5b7d90214"\n'
                  '# ancien mdp : Castor-2029\ntoken = os.getenv("TOKEN")\n',
    "src/wp-config.php": "<?php\ndefine('DB_PASSWORD', 'Herisson#88');\n",
    "cles/serveur.pem": f"-----BEGIN RSA PRIVATE KEY-----\n{PEM}\n-----END RSA PRIVATE KEY-----\n",
    "cles/serveur.pub": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFauxFauxFauxFaux user@test\n",
    ".git/notes.txt": "password=Ignore12345\n",
    "node_modules/x.js": 'password = "Ignore12345"\n',
    "image.bin": "\0\0password=Ignore12345\n",
}
SQL = "mot de passe de compte dans une sauvegarde"
ATTENDU = {
    (".env", 2, "mot de passe"), (".env", 3, "clé d'API"), (".env", 4, "clé d'API de test"),
    ("docs/notes.md", 2, "mot de passe"), ("journaux/app.log", 1, "jeton dans une adresse web"),
    ("journaux/app.log", 2, "identifiants encodés en base64"),
    ("journaux/app.log", 3, "mot de passe dans une adresse de connexion"),
    ("sauvegarde.sql", 6, SQL), ("sauvegarde.sql", 8, SQL),
    ("src/app.py", 2, "clé ou jeton dans une configuration"), ("src/app.py", 3, "mot de passe"),
    ("src/wp-config.php", 2, "mot de passe"), ("cles/serveur.pem", 1, "clé privée"),
}
SECRETS = ["Tournesol!42", LIVE, ESSAI, PEM, BASIC, "Girafe2031!", "faux9Jeton8Url7Abc", "Citron#2031", "Brouillard9",
           "Marmotte2031", "Pingouin77", "f3a9c1e07b2d4856a1c9e3f5b7d90214", "Castor-2029", "Herisson#88"]

for nom, contenu in FICHIERS.items():
    (TEST / nom).parent.mkdir(parents=True, exist_ok=True)
    (TEST / nom).write_text(contenu, encoding="utf-8")

def empreinte():
    return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in TEST.rglob("*") if p.is_file()}

def lancer(cible, depuis, *options):
    return subprocess.run([sys.executable, ICI / "chasseur.py", cible, *options], cwd=depuis, capture_output=True, text=True)

avant = empreinte()
r = lancer(TEST, ICI)
assert r.returncode == 0, r.stderr
print(r.stdout)
liste = json.loads((ICI / "secrets.json").read_text(encoding="utf-8"))
obtenu = {(x["fichier"], x["ligne"], x["type"]) for x in liste}
assert obtenu == ATTENDU and len(liste) == len(ATTENDU), f"en trop : {obtenu - ATTENDU}\nmanquants : {ATTENDU - obtenu}"
assert all(set(x) == {"fichier", "ligne", "type", "gravite"} for x in liste)
sorties = r.stdout + r.stderr + "".join((ICI / n).read_text(encoding="utf-8") for n in ("secrets.json", "rapport.html"))
assert not [s for s in SECRETS if s in sorties], "un secret apparaît en entier"
assert empreinte() == avant, "le dossier analysé a été modifié"
assert lancer(".", TEST).returncode != 0 and empreinte() == avant, "doit refuser d'écrire dans le dossier analysé"
print(f"OK : {len(ATTENDU)} secrets attendus, aucun faux positif, aucun secret en clair, dossier intact.")

# Mode CI : échec s'il y a un secret, succès sur un dossier propre.
PROPRE = ICI / "mini-test-propre"
PROPRE.mkdir(exist_ok=True)
(PROPRE / "lisezmoi.txt").write_text("Rien à signaler.\n", encoding="utf-8")
assert lancer(PROPRE, ICI, "--ci").returncode == 0, "--ci doit réussir sur un dossier propre"
assert lancer(TEST, ICI, "--ci").returncode == 1, "--ci doit échouer quand un secret est trouvé"
assert lancer(TEST, ICI, "--autre").stderr.startswith("Usage"), "option inconnue refusée"
print("OK : --ci sort en 1 avec des secrets, en 0 sans.")

# Aucun échange réseau : strace enregistre tous les appels système réseau du programme et de ses enfants.
def appels_reseau(*commande):
    journal = ICI / "reseau.log"
    subprocess.run(["strace", "-f", "-qq", "-e", "trace=%network", "-e", "signal=none", "-o", journal, sys.executable, *commande],
                   cwd=ICI, capture_output=True, check=True)
    return journal.read_text().strip()

temoin = "import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).connect(('127.0.0.1', 9))"
assert "connect(" in appels_reseau("-c", temoin), "la surveillance réseau ne voit rien : contrôle non valable"
trafic = appels_reseau(ICI / "chasseur.py", TEST)
assert not trafic, f"appel réseau détecté :\n{trafic}"
print("OK : aucun appel réseau (strace, témoin vérifié).")

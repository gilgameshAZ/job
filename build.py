"""Met à jour la page : déchiffre le modèle, relève les offres, calcule un score, rechiffre.
Aucune donnée personnelle ici : les réglages sont dans le modèle chiffré."""
import base64, datetime, json, os, re, sys, time, urllib.parse, urllib.request
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

IT = 600000
JOURNAL = []
def note(*a):
    s = " ".join(str(x) for x in a); print(s); JOURNAL.append(s)
def b64(x): return base64.b64encode(x).decode()
def cle(mdp, sel, n=IT): return PBKDF2HMAC(hashes.SHA256(), 32, sel, n).derive(mdp.encode())
def chiffrer(mdp, clair):
    sel, iv = os.urandom(16), os.urandom(12)
    return {"s": b64(sel), "i": b64(iv), "c": b64(AESGCM(cle(mdp, sel)).encrypt(iv, clair, None)), "n": IT}
def dechiffrer(mdp, d):
    return AESGCM(cle(mdp, base64.b64decode(d["s"]), d.get("n", IT))).decrypt(base64.b64decode(d["i"]), base64.b64decode(d["c"]), None)

def http(url, data=None, entetes=None):
    req = urllib.request.Request(url, data=data, headers=entetes or {})
    for essai in range(3):
        try:
            with urllib.request.urlopen(req, timeout=40) as r:
                return r.status, r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 502, 503) and essai < 2: time.sleep(3 * (essai + 1)); continue
            return e.code, e.read().decode("utf-8", "replace")[:300]
        except Exception as e:
            if essai < 2: time.sleep(3); continue
            return 0, str(e)[:200]

def jeton(ident, secret):
    for portee in ("api_offresdemploiv2 o2dsoffre", "api_offresdemploiv2", "o2dsoffre"):
        corps = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": ident, "client_secret": secret,
                                        "scope": portee}).encode()
        code, txt = http("https://entreprise.francetravail.fr/connexion/oauth2/access_token?realm=%2Fpartenaire", corps,
                         {"Content-Type": "application/x-www-form-urlencoded"})
        if code == 200:
            note("Jeton obtenu avec la portée :", portee); return json.loads(txt).get("access_token")
        note("Jeton refusé, portée", portee, "code", code, txt[:160])
    return None

def chercher(tok, params):
    if os.environ.get("FT_FAUX"):
        return json.load(open(os.environ["FT_FAUX"], encoding="utf-8")).get("resultats", [])
    url = "https://api.francetravail.io/partenaire/offresdemploi/v2/offres/search?" + urllib.parse.urlencode(params)
    code, txt = http(url, None, {"Authorization": "Bearer " + tok, "Accept": "application/json"})
    if code == 204: return []
    if code not in (200, 206):
        note("Recherche", params.get("motsCles"), "code", code, txt[:160]); return []
    try: return json.loads(txt).get("resultats", [])
    except Exception: return []

MOIS = ["janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre", "novembre", "décembre"]
def date_fr(d): return ("1er" if d.day == 1 else str(d.day)) + " " + MOIS[d.month - 1]
ANGLAIS = re.compile(r"\b(the|and|you|with|our|will|for|are|experience|team|skills)\b", re.I)
FRANCAIS = re.compile(r"\b(le|la|les|des|vous|nous|avec|pour|une|est|sera|notre)\b", re.I)

def convertir(r, fam, cfg, auj):
    titre = (r.get("intitule") or "").strip()
    desc = (r.get("description") or "").strip()
    if not titre or not re.search(cfg["garder"], titre, re.I) or re.search(cfg["exclure"], titre, re.I): return None
    if r.get("typeContrat") in cfg.get("contrats_exclus", []): return None
    if cfg.get("exclure_tout") and re.search(cfg["exclure_tout"], titre + " " + desc, re.I): return None
    lieu = (r.get("lieuTravail") or {}).get("libelle") or ""
    dep = lieu[:2] if re.match(r"\d\d", lieu) else ""
    zone = cfg["zones"].get(dep, "")
    tele = bool(re.search(cfg["teletravail"], titre + " " + desc, re.I))
    if not zone:
        if not tele: return None
        zone = "tt"
    score, raisons, freins = cfg["base"], [], []
    for regle in cfg["regles"]:
        cible = titre if regle.get("ou", "titre") == "titre" else titre + " " + desc
        if re.search(regle["si"], cible, re.I):
            score += regle["pts"]
            if regle.get("dit"): (raisons if regle["pts"] > 0 else freins).append(regle["dit"])
    part_var = bool(cfg.get("variable") and re.search(cfg["variable"], titre + " " + desc, re.I))
    if part_var: score -= 12; freins.insert(0, "Part variable mentionnée dans l'annonce")
    contrat = r.get("typeContratLibelle") or r.get("typeContrat") or ""
    if r.get("typeContrat") == "CDI": score += 5
    exp = r.get("experienceLibelle") or ""
    m = re.search(r"(\d+)\s*An", exp)
    if m and int(m.group(1)) >= 8: score -= 12; freins.append("Expérience demandée : " + exp.lower())
    lang = "en" if len(ANGLAIS.findall(desc)) > 2 * len(FRANCAIS.findall(desc)) + 5 else "fr"
    try: cree = datetime.datetime.fromisoformat((r.get("dateCreation") or "")[:19])
    except Exception: cree = None
    age = (auj - cree.date()).days if cree else 99
    if age > cfg.get("age_max", 45): return None
    ville = re.sub(r"^\d+\s*-\s*", "", lieu).title()
    url = (r.get("origineOffre") or {}).get("urlOrigine") or ("https://candidat.francetravail.fr/offres/recherche/detail/" + str(r.get("id")))
    return {"id": "ft" + str(r.get("id")), "t": titre[:140], "e": ((r.get("entreprise") or {}).get("nom") or "Employeur non communiqué")[:80],
            "l": ville[:60], "z": zone, "f": fam, "c": contrat[:60], "s": ((r.get("salaire") or {}).get("libelle") or "")[:70],
            "tt": "Complet" if (tele and zone == "tt") else "", "d": date_fr(cree) if cree else "", "ts": cree.isoformat()[:10] if cree else "",
            "score": max(20, min(92, score)), "plus": raisons[:3], "moins": freins[:3], "url": url if url.startswith("https://") else "",
            "src": "France Travail", "direct": True, "verif": "En ligne le " + date_fr(auj), "neuf": age <= 3, "lang": lang,
            "desc": desc[:1800], "exp": exp, "vr": part_var}

def main():
    mdp = os.environ.get("MOT_DE_PASSE", "")
    if not mdp: note("Secret MOT_DE_PASSE manquant."); return 1
    try: lot = json.loads(dechiffrer(mdp, json.load(open("modele.enc", encoding="utf-8"))))
    except Exception: note("Le mot de passe ne déchiffre pas le modèle."); return 1
    cfg, page = lot["config"], lot["page"]
    auj = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=1))).date()
    offres = {}
    tok = "faux" if os.environ.get("FT_FAUX") else jeton(os.environ.get("FT_ID", ""), os.environ.get("FT_SECRET", ""))
    if tok:
        for fam, mots in cfg["recherches"].items():
            for mot in mots:
                for extra in ({"departement": ",".join(k for k in cfg["zones"])}, None):
                    if extra is None:
                        if not cfg.get("mots_tele"): continue
                        params = {"motsCles": mot + " " + cfg["mots_tele"], "range": "0-49", "publieeDepuis": 31}
                    else:
                        params = dict({"motsCles": mot, "range": "0-149", "publieeDepuis": 31}, **extra)
                    res = chercher(tok, params)
                    for r in res:
                        o = convertir(r, fam, cfg, auj)
                        if o and (o["id"] not in offres or offres[o["id"]]["score"] < o["score"]): offres[o["id"]] = o
                    time.sleep(0.4)
        note("Offres retenues :", len(offres))
    liste = sorted(offres.values(), key=lambda o: -o["score"])[: cfg.get("max", 250)]
    if not liste and os.path.exists("index.html") and tok is None:
        note("Aucune mise à jour : la page existante est conservée.")
        open("journal.txt", "w", encoding="utf-8").write(str(auj) + "\n" + "\n".join(JOURNAL) + "\n"); return 0
    sur = lambda v: json.dumps(v, ensure_ascii=False).replace("<", "\\u003c")
    clair = page.replace("/*@@FT@@*/[]", sur(liste)).replace('/*@@MAJ@@*/""', sur(date_fr(auj)))
    html = lot["coque"].replace("@@D@@", json.dumps(chiffrer(mdp, clair.encode("utf-8"))))
    open("index.html", "w", encoding="utf-8").write(html)
    open("journal.txt", "w", encoding="utf-8").write(str(auj) + "\n" + "\n".join(JOURNAL) + "\n")
    return 0

if __name__ == "__main__":
    sys.exit(main())

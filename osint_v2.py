#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
╔═══════════════════════════════════════════════════════╗
║          OSINT PERSONAL IDENTITY SCANNER v2.0         ║
║   Recherche sur soi-même - APIs gratuites uniquement  ║
╚═══════════════════════════════════════════════════════╝

Modules couverts :
  - Email     : Holehe, XposedOrNot, LeakCheck, Gravatar, GitHub, crt.sh
  - Téléphone : phonenumbers (local), NumLookup (gratuit), CallerID
  - Nom/Prénom: Sherlock, Maigret, SocialScan, Reddit, GitHub, Wikipedia
  - Socials   : Twitter/X (nitter), Instagram (public), LinkedIn (public),
                TikTok, YouTube, Twitch, Pinterest, Snapchat, Tumblr, Medium,
                Dev.to, Keybase, Steam, Last.fm, Spotify (public)
  - Export    : JSON + rapport HTML interactif

Usage :
  py osint_v2.py --email moi@gmail.com
  py osint_v2.py --phone +33612345678
  py osint_v2.py --name "Jean Dupont" --username jeandupont --deep
  py osint_v2.py --email moi@gmail.com --name "Jean Dupont" --phone +33612345678 --deep

Dépendances (toutes gratuites) :
  pip install aiohttp beautifulsoup4 fake-useragent phonenumbers
  pip install socialscan==1.4.0 holehe maigret
  git clone https://github.com/sherlock-project/sherlock.git
"""

import asyncio
import argparse
import json
import hashlib
import sys
import os
import re
import time
import html as html_module
from datetime import datetime
from urllib.parse import quote, urljoin
from typing import Dict, List, Optional, Any, Tuple

# ─── Dépendances obligatoires ───────────────────────────────────────────────
try:
    import aiohttp
    from bs4 import BeautifulSoup
except ImportError as e:
    print(f"[!] Dépendance manquante: {e}")
    print("    pip install aiohttp beautifulsoup4")
    sys.exit(1)

try:
    from fake_useragent import UserAgent
    _ua = UserAgent()
    def random_ua(): return _ua.random
except Exception:
    def random_ua(): return (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0.0.0 Safari/537.36"
    )

try:
    import phonenumbers
    from phonenumbers import carrier, geocoder, timezone
    PHONENUMBERS_OK = True
except ImportError:
    PHONENUMBERS_OK = False
    print("[!] phonenumbers non installé. pip install phonenumbers")

try:
    from socialscan.util import sync_execute_queries
    SOCIALSCAN_OK = True
except ImportError:
    SOCIALSCAN_OK = False
    print("[!] socialscan non disponible. pip install socialscan==1.4.0")

# ─── Configuration ───────────────────────────────────────────────────────────
CACHE_DIR  = "./osint_cache"
OUTPUT_DIR = "./osint_reports"
os.makedirs(CACHE_DIR,  exist_ok=True)
os.makedirs(OUTPUT_DIR, exist_ok=True)

CACHE_TTL  = 7 * 86400   # 7 jours
REQ_TIMEOUT = 20          # secondes
CONCURRENCY = 20          # requêtes simultanées max

# ─── Plateformes à vérifier (username) ──────────────────────────────────────
# Format : (nom_affichage, url_pattern, marqueur_présence)
SOCIAL_PLATFORMS = [
    # Grands réseaux
    ("Twitter/X",    "https://x.com/{}",                   None),
    ("Instagram",    "https://www.instagram.com/{}/",       None),
    ("TikTok",       "https://www.tiktok.com/@{}",          None),
    ("YouTube",      "https://www.youtube.com/@{}",         None),
    ("Facebook",     "https://www.facebook.com/{}",         None),
    ("LinkedIn",     "https://www.linkedin.com/in/{}/",     None),
    ("Pinterest",    "https://www.pinterest.fr/{}/",        None),
    ("Snapchat",     "https://www.snapchat.com/add/{}",     None),
    # Tech / Dev
    ("GitHub",       "https://github.com/{}",               None),
    ("GitLab",       "https://gitlab.com/{}",               None),
    ("Dev.to",       "https://dev.to/{}",                   None),
    ("HackerNews",   "https://news.ycombinator.com/user?id={}", "user?id="),
    ("StackOverflow","https://stackoverflow.com/users/{}",  None),
    ("Keybase",      "https://keybase.io/{}",               None),
    ("Replit",       "https://replit.com/@{}",              None),
    ("Codepen",      "https://codepen.io/{}",               None),
    # Contenu / Créa
    ("Medium",       "https://medium.com/@{}",              None),
    ("Substack",     "https://{}.substack.com",             None),
    ("Tumblr",       "https://{}.tumblr.com",               None),
    ("WordPress",    "https://{}.wordpress.com",            None),
    # Jeux / Loisirs
    ("Twitch",       "https://www.twitch.tv/{}",            None),
    ("Steam",        "https://steamcommunity.com/id/{}",    None),
    ("Reddit",       "https://www.reddit.com/user/{}",      None),
    # Musique
    ("Last.fm",      "https://www.last.fm/user/{}",         None),
    ("SoundCloud",   "https://soundcloud.com/{}",           None),
    # Autres
    ("Flickr",       "https://www.flickr.com/people/{}",    None),
    ("Vimeo",        "https://vimeo.com/{}",                None),
    ("Patreon",      "https://www.patreon.com/{}",          None),
    ("Ko-fi",        "https://ko-fi.com/{}",                None),
    ("About.me",     "https://about.me/{}",                 None),
]


# ════════════════════════════════════════════════════════════════════════════
# Cache simple (fichiers JSON)
# ════════════════════════════════════════════════════════════════════════════
class Cache:
    @staticmethod
    def _path(key: str) -> str:
        h = hashlib.md5(key.encode()).hexdigest()
        return os.path.join(CACHE_DIR, f"{h}.json")

    @staticmethod
    def get(key: str) -> Optional[Any]:
        p = Cache._path(key)
        if not os.path.exists(p):
            return None
        try:
            with open(p, encoding="utf-8") as f:
                d = json.load(f)
            if time.time() - d.get("ts", 0) < CACHE_TTL:
                return d.get("v")
        except Exception:
            pass
        return None

    @staticmethod
    def set(key: str, value: Any):
        try:
            with open(Cache._path(key), "w", encoding="utf-8") as f:
                json.dump({"ts": time.time(), "v": value}, f)
        except Exception:
            pass


# ════════════════════════════════════════════════════════════════════════════
# Client HTTP asynchrone avec cache, retry, rate-limit
# ════════════════════════════════════════════════════════════════════════════
class HTTP:
    def __init__(self):
        self._session: Optional[aiohttp.ClientSession] = None
        self._sem = asyncio.Semaphore(CONCURRENCY)

    async def session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            timeout = aiohttp.ClientTimeout(total=REQ_TIMEOUT)
            connector = aiohttp.TCPConnector(ssl=False, limit=CONCURRENCY)
            self._session = aiohttp.ClientSession(
                timeout=timeout, connector=connector
            )
        return self._session

    async def close(self):
        if self._session and not self._session.closed:
            await self._session.close()

    async def get(
        self,
        url: str,
        headers: Optional[Dict] = None,
        allow_redirects: bool = True,
        use_cache: bool = True,
        retries: int = 2,
    ) -> Tuple[Optional[int], Optional[str]]:
        """Retourne (status_code, body_text) ou (None, None) en cas d'erreur."""
        cache_key = f"GET:{url}"
        if use_cache:
            cached = Cache.get(cache_key)
            if cached is not None:
                return cached.get("status"), cached.get("body")

        h = {"User-Agent": random_ua(), **(headers or {})}
        async with self._sem:
            for attempt in range(retries + 1):
                try:
                    sess = await self.session()
                    async with sess.get(
                        url, headers=h,
                        allow_redirects=allow_redirects,
                    ) as resp:
                        body = await resp.text(errors="replace")
                        result = {"status": resp.status, "body": body}
                        if use_cache and resp.status in (200, 404):
                            Cache.set(cache_key, result)
                        return resp.status, body
                except asyncio.TimeoutError:
                    if attempt == retries:
                        return None, None
                    await asyncio.sleep(1)
                except Exception:
                    return None, None
        return None, None

    async def head(self, url: str, headers: Optional[Dict] = None) -> Optional[int]:
        h = {"User-Agent": random_ua(), **(headers or {})}
        async with self._sem:
            try:
                sess = await self.session()
                async with sess.head(url, headers=h, allow_redirects=True) as resp:
                    return resp.status
            except Exception:
                return None


# ════════════════════════════════════════════════════════════════════════════
# Résultats structurés
# ════════════════════════════════════════════════════════════════════════════
class Finding:
    """Un résultat individuel trouvé par un module."""
    def __init__(self, source: str, label: str, value: str,
                 url: str = "", severity: str = "info"):
        self.source   = source    # nom du module
        self.label    = label     # clé humaine (ex: "Compte trouvé")
        self.value    = value     # valeur (ex: "twitter.com/jean")
        self.url      = url       # lien cliquable
        self.severity = severity  # info | warning | danger

    def to_dict(self) -> Dict:
        return {
            "source":   self.source,
            "label":    self.label,
            "value":    self.value,
            "url":      self.url,
            "severity": self.severity,
        }


# ════════════════════════════════════════════════════════════════════════════
# Moteur OSINT
# ════════════════════════════════════════════════════════════════════════════
class OSINTEngine:

    def __init__(self, args):
        self.args     = args
        self.http     = HTTP()
        self.findings: List[Finding] = []
        self.errors:   List[str]     = []
        self.start_ts = time.time()
        self.target   = {
            "email":    getattr(args, "email",    None),
            "phone":    getattr(args, "phone",    None),
            "name":     getattr(args, "name",     None),
            "username": getattr(args, "username", None),
        }
        # Dérive un username depuis le nom si non fourni
        if self.target["name"] and not self.target["username"]:
            self.target["username"] = (
                self.target["name"].lower()
                    .replace(" ", "")
                    .replace("-", "")
                    .replace("'", "")
            )

    def add(self, source, label, value, url="", severity="info"):
        self.findings.append(Finding(source, label, value, url, severity))
        icon = {"info": "ℹ", "warning": "⚠️", "danger": "🔴"}.get(severity, "·")
        print(f"  {icon} [{source}] {label}: {value}")

    # ── Lancement principal ──────────────────────────────────────────────────
    async def run(self):
        tasks = []
        if self.target["email"]:
            print(f"\n{'─'*50}")
            print(f"  📧  EMAIL : {self.target['email']}")
            print(f"{'─'*50}")
            tasks += [
                self._mod_gravatar(),
                self._mod_xposedornot(),
                self._mod_leakcheck(),
                self._mod_github_email(),
                self._mod_crtsh(),
                self._mod_holehe(),
            ]
            if SOCIALSCAN_OK:
                tasks.append(self._mod_socialscan_email())

        if self.target["phone"]:
            print(f"\n{'─'*50}")
            print(f"  📱  TÉLÉPHONE : {self.target['phone']}")
            print(f"{'─'*50}")
            tasks += [
                self._mod_phonenumbers(),
                self._mod_numlookup(),
            ]

        if self.target["name"] or self.target["username"]:
            u = self.target["username"] or ""
            print(f"\n{'─'*50}")
            print(f"  👤  NOM : {self.target['name']}  |  USERNAME : {u}")
            print(f"{'─'*50}")
            tasks += [
                self._mod_social_platforms(),
                self._mod_github_user(),
                self._mod_reddit_user(),
                self._mod_wikipedia(),
                self._mod_sherlock(),
                self._mod_maigret(),
            ]
            if SOCIALSCAN_OK:
                tasks.append(self._mod_socialscan_username())

        await asyncio.gather(*tasks)
        await self.http.close()
        self._export()

    # ════════════════════════════════════════════════════════════════════════
    # MODULE : Gravatar
    # ════════════════════════════════════════════════════════════════════════
    async def _mod_gravatar(self):
        email = self.target["email"]
        h = hashlib.md5(email.lower().strip().encode()).hexdigest()
        url = f"https://www.gravatar.com/{h}.json"
        status, body = await self.http.get(url)
        if status == 200 and body:
            try:
                data = json.loads(body)
                entry = data["entry"][0]
                name = entry.get("displayName", "N/A")
                profile_url = entry.get("profileUrl", f"https://www.gravatar.com/{h}")
                self.add("Gravatar", "Profil trouvé", name, profile_url, "warning")
                for account in entry.get("accounts", []):
                    self.add("Gravatar", "Compte lié",
                             account.get("display", ""), account.get("url", ""), "warning")
            except Exception:
                pass

    # ════════════════════════════════════════════════════════════════════════
    # MODULE : XposedOrNot (fuites de données)
    # ════════════════════════════════════════════════════════════════════════
    async def _mod_xposedornot(self):
        email = self.target["email"]
        url = f"https://api.xposedornot.com/v1/check-email/{quote(email)}"
        status, body = await self.http.get(url)
        if body:
            try:
                data = json.loads(body)
                breaches = data.get("breaches", [[]])[0] if data.get("breaches") else []
                if breaches:
                    self.add("XposedOrNot", f"{len(breaches)} fuite(s) de données",
                             ", ".join(breaches[:5]) + ("..." if len(breaches) > 5 else ""),
                             "https://xposedornot.com/", "danger")
                else:
                    self.add("XposedOrNot", "Aucune fuite connue", "✓ Email non exposé")
            except Exception:
                pass

    # ════════════════════════════════════════════════════════════════════════
    # MODULE : LeakCheck (fuites de données)
    # ════════════════════════════════════════════════════════════════════════
    async def _mod_leakcheck(self):
        email = self.target["email"]
        url = f"https://leakcheck.net/api/public?check={quote(email)}"
        status, body = await self.http.get(url)
        if body:
            try:
                data = json.loads(body)
                found = data.get("found", 0)
                if found:
                    sources = data.get("sources", [])
                    self.add("LeakCheck", f"{found} source(s) exposée(s)",
                             ", ".join(sources[:5]),
                             "https://leakcheck.net/", "danger")
                else:
                    self.add("LeakCheck", "Aucune fuite connue", "✓ Email non exposé")
            except Exception:
                pass

    # ════════════════════════════════════════════════════════════════════════
    # MODULE : GitHub (recherche par email)
    # ════════════════════════════════════════════════════════════════════════
    async def _mod_github_email(self):
        email = self.target["email"]
        url = f"https://api.github.com/search/commits?q=author-email:{quote(email)}&per_page=3"
        headers = {"Accept": "application/vnd.github.cloak-preview"}
        status, body = await self.http.get(url, headers=headers)
        if status == 200 and body:
            try:
                data = json.loads(body)
                count = data.get("total_count", 0)
                if count > 0:
                    items = data.get("items", [])
                    usernames = list(set(
                        i["author"]["login"] for i in items
                        if i.get("author") and i["author"].get("login")
                    ))
                    self.add("GitHub", f"Email dans {count} commit(s) public(s)",
                             f"Comptes: {', '.join(usernames)}",
                             f"https://github.com/{usernames[0]}" if usernames else "",
                             "warning")
                    # Met à jour le username si pas défini
                    if usernames and not self.target.get("username"):
                        self.target["username"] = usernames[0]
            except Exception:
                pass

    # ════════════════════════════════════════════════════════════════════════
    # MODULE : crt.sh (certificats SSL associés à l'email)
    # ════════════════════════════════════════════════════════════════════════
    async def _mod_crtsh(self):
        email = self.target["email"]
        url = f"https://crt.sh/?q={quote(email)}&output=json"
        status, body = await self.http.get(url)
        if status == 200 and body:
            try:
                certs = json.loads(body)
                domains = list(set(
                    c.get("common_name", "") for c in certs
                    if c.get("common_name") and "@" not in c.get("common_name", "")
                ))
                if domains:
                    self.add("crt.sh", f"{len(domains)} domaine(s) SSL associé(s)",
                             ", ".join(domains[:5]),
                             f"https://crt.sh/?q={quote(email)}", "warning")
            except Exception:
                pass

    # ════════════════════════════════════════════════════════════════════════
    # MODULE : Holehe
    # ════════════════════════════════════════════════════════════════════════
    async def _mod_holehe(self):
        email = self.target["email"]
        try:
            import importlib
            import pkgutil
            import holehe.modules as holehe_mods

            module_list = []
            for _, modname, _ in pkgutil.walk_packages(
                path=holehe_mods.__path__,
                prefix=holehe_mods.__name__ + ".",
                onerror=lambda x: None,
            ):
                try:
                    mod = importlib.import_module(modname)
                    func_name = modname.split(".")[-1]
                    if hasattr(mod, func_name):
                        module_list.append((func_name, getattr(mod, func_name)))
                except Exception:
                    pass

            if not module_list:
                return

            sem = asyncio.Semaphore(15)
            found = []

            async with aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=15)
            ) as session:
                async def _check(name, func):
                    async with sem:
                        try:
                            data = {
                                "email": email, "used": False, "exists": False,
                                "emailrecovery": None, "phoneNumber": None, "others": None,
                            }
                            await func(email, session, data)
                            if data.get("exists"):
                                return name
                        except Exception:
                            pass
                        return None

                results = await asyncio.gather(
                    *[_check(n, f) for n, f in module_list]
                )

            found = [r for r in results if r]
            if found:
                for site in found:
                    self.add("Holehe", "Compte trouvé", site,
                             f"https://{site}.com", "warning")
            else:
                self.add("Holehe", "Résultat", "Aucun compte détecté via cet email")

        except ImportError:
            self.errors.append("Holehe non installé: pip install holehe")
        except Exception as e:
            self.errors.append(f"Holehe erreur: {e}")

    # ════════════════════════════════════════════════════════════════════════
    # MODULE : SocialScan (email)
    # ════════════════════════════════════════════════════════════════════════
    async def _mod_socialscan_email(self):
        email = self.target["email"]
        try:
            loop = asyncio.get_event_loop()
            results = await loop.run_in_executor(
                None, lambda: sync_execute_queries([email])
            )
            taken = [r for r in results if not r.available]
            for r in taken:
                self.add("SocialScan", "Email enregistré sur",
                         r.platform, getattr(r, "url", ""), "warning")
        except Exception as e:
            self.errors.append(f"SocialScan (email): {e}")

    # ════════════════════════════════════════════════════════════════════════
    # MODULE : phonenumbers (analyse locale)
    # ════════════════════════════════════════════════════════════════════════
    async def _mod_phonenumbers(self):
        phone = self.target["phone"]
        if not PHONENUMBERS_OK:
            self.errors.append("phonenumbers non installé")
            return
        try:
            p = phonenumbers.parse(phone, None)
            is_valid = phonenumbers.is_valid_number(p)
            country  = geocoder.country_name_for_number(p, "fr")
            region   = geocoder.description_for_number(p, "fr")
            op       = carrier.name_for_number(p, "fr")
            tzones   = timezone.time_zones_for_number(p)
            num_type = phonenumbers.number_type(p)
            type_str = {
                0: "Fixe", 1: "Mobile", 2: "Fixe ou Mobile",
                3: "Numéro court", 4: "Numéro gratuit", 6: "VoIP",
            }.get(num_type, f"Type {num_type}")

            sev = "info" if is_valid else "warning"
            self.add("phonenumbers", "Validité", "✓ Valide" if is_valid else "✗ Invalide", severity=sev)
            if country:
                self.add("phonenumbers", "Pays", country, severity="info")
            if region and region != country:
                self.add("phonenumbers", "Région", region, severity="info")
            if op:
                self.add("phonenumbers", "Opérateur", op, severity="info")
            self.add("phonenumbers", "Type", type_str, severity="info")
            if tzones:
                self.add("phonenumbers", "Fuseau horaire", ", ".join(tzones), severity="info")
            intl_format = phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
            self.add("phonenumbers", "Format international", intl_format, severity="info")
        except Exception as e:
            self.errors.append(f"phonenumbers: {e}")

    # ════════════════════════════════════════════════════════════════════════
    # MODULE : NumLookup (gratuit, sans clé)
    # ════════════════════════════════════════════════════════════════════════
    async def _mod_numlookup(self):
        phone = self.target["phone"]
        # Nettoie le numéro pour l'URL
        clean = phone.replace("+", "").replace(" ", "").replace("-", "")
        url = f"https://www.numlookup.com/free-api/lookup?number={clean}"
        status, body = await self.http.get(url)
        if status == 200 and body:
            try:
                data = json.loads(body)
                if data.get("name"):
                    self.add("NumLookup", "Nom associé", data["name"],
                             severity="danger")
                if data.get("carrier"):
                    self.add("NumLookup", "Opérateur confirmé", data["carrier"],
                             severity="info")
                if data.get("location"):
                    self.add("NumLookup", "Localisation", data["location"],
                             severity="info")
                if data.get("spam_score") and int(data.get("spam_score", 0)) > 0:
                    self.add("NumLookup", "Score spam",
                             str(data["spam_score"]) + "%", severity="warning")
            except Exception:
                pass

    # ════════════════════════════════════════════════════════════════════════
    # MODULE : Vérification directe des plateformes sociales
    # ════════════════════════════════════════════════════════════════════════
    async def _mod_social_platforms(self):
        username = self.target.get("username")
        if not username:
            return

        sem = asyncio.Semaphore(15)

        async def check_one(display_name: str, url_pattern: str, marker: Optional[str]):
            async with sem:
                url = url_pattern.format(username)
                status = await self.http.head(url)
                if status and status == 200:
                    # Vérification supplémentaire pour éviter les faux positifs
                    if marker:
                        _, body = await self.http.get(url, use_cache=True)
                        if body and marker not in body:
                            return
                    self.add("Socials", f"Profil trouvé", display_name, url, "warning")

        tasks = [
            check_one(name, pattern, marker)
            for name, pattern, marker in SOCIAL_PLATFORMS
        ]
        await asyncio.gather(*tasks)

    # ════════════════════════════════════════════════════════════════════════
    # MODULE : GitHub (profil utilisateur)
    # ════════════════════════════════════════════════════════════════════════
    async def _mod_github_user(self):
        username = self.target.get("username")
        if not username:
            return
        url = f"https://api.github.com/users/{quote(username)}"
        status, body = await self.http.get(url)
        if status == 200 and body:
            try:
                data = json.loads(body)
                self.add("GitHub", "Profil public",
                         data.get("name") or data.get("login", ""),
                         data.get("html_url", ""), "warning")
                if data.get("email"):
                    self.add("GitHub", "Email public", data["email"], severity="danger")
                if data.get("location"):
                    self.add("GitHub", "Localisation", data["location"], severity="warning")
                if data.get("company"):
                    self.add("GitHub", "Entreprise", data["company"], severity="info")
                if data.get("blog"):
                    self.add("GitHub", "Blog/Site", data["blog"],
                             data["blog"] if data["blog"].startswith("http") else "", "info")
                repos = data.get("public_repos", 0)
                followers = data.get("followers", 0)
                self.add("GitHub", "Stats", f"{repos} repos · {followers} followers",
                         data.get("html_url", ""))
            except Exception:
                pass

    # ════════════════════════════════════════════════════════════════════════
    # MODULE : Reddit (profil utilisateur)
    # ════════════════════════════════════════════════════════════════════════
    async def _mod_reddit_user(self):
        username = self.target.get("username")
        if not username:
            return
        url = f"https://www.reddit.com/user/{quote(username)}/about.json"
        headers = {"Accept": "application/json"}
        status, body = await self.http.get(url, headers=headers)
        if status == 200 and body:
            try:
                data = json.loads(body)
                d = data.get("data", {})
                if d.get("name"):
                    karma  = d.get("link_karma", 0) + d.get("comment_karma", 0)
                    created = datetime.fromtimestamp(d.get("created_utc", 0)).strftime("%Y-%m-%d")
                    self.add("Reddit", "Compte trouvé",
                             f"u/{d['name']} · karma: {karma} · créé: {created}",
                             f"https://www.reddit.com/user/{d['name']}", "warning")
                    if d.get("subreddit", {}).get("public_description"):
                        self.add("Reddit", "Bio",
                                 d["subreddit"]["public_description"][:120])
            except Exception:
                pass

    # ════════════════════════════════════════════════════════════════════════
    # MODULE : Wikipedia (nom complet)
    # ════════════════════════════════════════════════════════════════════════
    async def _mod_wikipedia(self):
        name = self.target.get("name")
        if not name:
            return
        # Essaie FR puis EN
        for lang in ("fr", "en"):
            url = (
                f"https://{lang}.wikipedia.org/w/api.php"
                f"?action=query&titles={quote(name)}&prop=info&inprop=url&format=json"
            )
            status, body = await self.http.get(url)
            if status == 200 and body:
                try:
                    data = json.loads(body)
                    pages = data.get("query", {}).get("pages", {})
                    for page_id, page in pages.items():
                        if page_id != "-1" and page.get("fullurl"):
                            self.add("Wikipedia", f"Page trouvée ({lang})",
                                     page.get("title", name),
                                     page["fullurl"], "warning")
                            break
                except Exception:
                    pass

    # ════════════════════════════════════════════════════════════════════════
    # MODULE : SocialScan (username)
    # ════════════════════════════════════════════════════════════════════════
    async def _mod_socialscan_username(self):
        username = self.target.get("username")
        if not username:
            return
        try:
            loop = asyncio.get_event_loop()
            results = await loop.run_in_executor(
                None, lambda: sync_execute_queries([username])
            )
            taken = [r for r in results if not r.available]
            for r in taken:
                self.add("SocialScan", "Username pris sur",
                         r.platform, getattr(r, "url", ""), "warning")
        except Exception as e:
            self.errors.append(f"SocialScan (username): {e}")

    # ════════════════════════════════════════════════════════════════════════
    # MODULE : Sherlock
    # ════════════════════════════════════════════════════════════════════════
    async def _mod_sherlock(self):
        username = self.target.get("username")
        if not username:
            return

        candidates = [
            "./sherlock/sherlock/sherlock.py",
            "./sherlock/sherlock.py",
            os.path.join(os.path.dirname(__file__), "sherlock", "sherlock.py"),
        ]
        path = next((c for c in candidates if os.path.exists(c)), None)
        if not path:
            self.errors.append("Sherlock non trouvé: git clone https://github.com/sherlock-project/sherlock.git")
            return

        try:
            proc = await asyncio.create_subprocess_exec(
                sys.executable, path, username,
                "--timeout", "10", "--print-found", "--no-color",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=180)
            except asyncio.TimeoutError:
                proc.kill()
                return

            for line in stdout.decode(errors="replace").splitlines():
                if "[+]" in line:
                    parts = line.split(": ", 1)
                    site = parts[0].replace("[+]", "").strip()
                    url  = parts[1].strip() if len(parts) > 1 else ""
                    self.add("Sherlock", "Profil trouvé", site, url, "warning")
        except Exception as e:
            self.errors.append(f"Sherlock: {e}")

    # ════════════════════════════════════════════════════════════════════════
    # MODULE : Maigret
    # ════════════════════════════════════════════════════════════════════════
    async def _mod_maigret(self):
        username = self.target.get("username")
        if not username:
            return
        try:
            proc = await asyncio.create_subprocess_exec(
                sys.executable, "-m", "maigret", username,
                "--simple", "--no-color",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=180)
            except asyncio.TimeoutError:
                proc.kill()
                return

            for line in stdout.decode(errors="replace").splitlines():
                if "[+]" in line and "http" in line:
                    parts = line.split("http", 1)
                    label = parts[0].replace("[+]", "").strip().rstrip(":")
                    url   = "http" + parts[1].strip()
                    self.add("Maigret", "Profil trouvé", label, url, "warning")
        except FileNotFoundError:
            self.errors.append("Maigret non installé: pip install maigret")
        except Exception as e:
            self.errors.append(f"Maigret: {e}")

    # ════════════════════════════════════════════════════════════════════════
    # Export JSON + HTML
    # ════════════════════════════════════════════════════════════════════════
    def _export(self):
        elapsed = time.time() - self.start_ts
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        target_id = (
            self.target.get("email") or
            self.target.get("name") or
            self.target.get("phone") or "scan"
        )
        safe_id = re.sub(r"[^\w\-.]", "_", target_id)

        # ── JSON ──────────────────────────────────────────────────────────
        json_path = os.path.join(OUTPUT_DIR, f"osint_{safe_id}_{ts}.json")
        output = {
            "meta": {
                "target": self.target,
                "scan_date": datetime.now().isoformat(),
                "duration_s": round(elapsed, 2),
                "total_findings": len(self.findings),
                "errors": self.errors,
            },
            "findings": [f.to_dict() for f in self.findings],
        }
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(output, f, indent=2, ensure_ascii=False)

        # ── HTML ──────────────────────────────────────────────────────────
        html_path = os.path.join(OUTPUT_DIR, f"osint_{safe_id}_{ts}.html")
        self._write_html(html_path, output)

        # ── Console ───────────────────────────────────────────────────────
        dangers  = [f for f in self.findings if f.severity == "danger"]
        warnings = [f for f in self.findings if f.severity == "warning"]

        print(f"\n{'═'*50}")
        print(f"  ✅  SCAN TERMINÉ EN {elapsed:.1f}s")
        print(f"  🔴  Alertes critiques : {len(dangers)}")
        print(f"  ⚠️   Avertissements   : {len(warnings)}")
        print(f"  📄  JSON  : {json_path}")
        print(f"  🌐  HTML  : {html_path}")
        if self.errors:
            print(f"\n  ⚙️  Modules non disponibles :")
            for e in self.errors:
                print(f"    · {e}")
        print(f"{'═'*50}\n")

    def _write_html(self, path: str, data: Dict):
        meta      = data["meta"]
        findings  = data["findings"]
        target    = meta["target"]

        # Groupe par source
        by_source: Dict[str, List] = {}
        for f in findings:
            by_source.setdefault(f["source"], []).append(f)

        sev_color = {"danger": "#ff4757", "warning": "#ffa502", "info": "#2ed573"}
        sev_icon  = {"danger": "🔴", "warning": "⚠️", "info": "ℹ️"}

        def badge(sev):
            c = sev_color.get(sev, "#999")
            return f'<span style="background:{c};color:#fff;padding:2px 8px;border-radius:12px;font-size:.75em;font-weight:700;letter-spacing:.5px">{sev.upper()}</span>'

        def cards_html():
            parts = []
            for source, items in by_source.items():
                rows = ""
                for f in items:
                    val = html_module.escape(f["value"])
                    lbl = html_module.escape(f["label"])
                    url = f["url"]
                    if url:
                        val = f'<a href="{html_module.escape(url)}" target="_blank" rel="noopener">{val} ↗</a>'
                    rows += f"""
                    <tr>
                      <td style="color:#aaa;white-space:nowrap;padding:8px 12px">{lbl}</td>
                      <td style="padding:8px 12px">{val}</td>
                      <td style="padding:8px 12px;text-align:right">{badge(f['severity'])}</td>
                    </tr>"""
                danger_count  = sum(1 for f in items if f["severity"] == "danger")
                warn_count    = sum(1 for f in items if f["severity"] == "warning")
                header_color  = "#ff4757" if danger_count else "#ffa502" if warn_count else "#2ed573"
                parts.append(f"""
                <div class="card">
                  <div class="card-header" style="border-left:4px solid {header_color}">
                    <span class="card-title">{html_module.escape(source)}</span>
                    <span style="color:#aaa;font-size:.85em">{len(items)} résultat(s)</span>
                  </div>
                  <table style="width:100%;border-collapse:collapse">{rows}</table>
                </div>""")
            return "\n".join(parts)

        def target_tags():
            tags = []
            for k, v in target.items():
                if v:
                    tags.append(f'<span class="tag">{html_module.escape(k)}: <strong>{html_module.escape(v)}</strong></span>')
            return " ".join(tags)

        total     = len(findings)
        dangers   = sum(1 for f in findings if f["severity"] == "danger")
        warnings_ = sum(1 for f in findings if f["severity"] == "warning")
        scan_date = meta["scan_date"][:19].replace("T", " ")

        html = f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>OSINT Report – {html_module.escape(target.get('name') or target.get('email') or 'Scan')}</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Syne:wght@400;700;800&display=swap');
  *, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}
  :root {{
    --bg:    #0d0f14;
    --panel: #141720;
    --border:#222840;
    --text:  #e2e8f0;
    --muted: #64748b;
    --accent:#7c6af7;
  }}
  body {{
    background: var(--bg);
    color: var(--text);
    font-family: 'Syne', sans-serif;
    min-height: 100vh;
    padding: 2rem 1rem;
  }}
  a {{ color: var(--accent); text-decoration: none; }}
  a:hover {{ text-decoration: underline; }}

  /* Header */
  .header {{
    max-width: 900px; margin: 0 auto 2.5rem;
    border-bottom: 1px solid var(--border);
    padding-bottom: 1.5rem;
  }}
  .logo {{
    font-family: 'JetBrains Mono', monospace;
    font-size: .75rem;
    color: var(--accent);
    letter-spacing: 3px;
    margin-bottom: .5rem;
    opacity: .8;
  }}
  h1 {{
    font-size: 2.2rem;
    font-weight: 800;
    background: linear-gradient(135deg, #e2e8f0 30%, #7c6af7);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    background-clip: text;
  }}
  .meta {{
    font-size: .82rem;
    color: var(--muted);
    margin-top: .5rem;
    font-family: 'JetBrains Mono', monospace;
  }}
  .tag {{
    display: inline-block;
    background: rgba(124,106,247,.15);
    border: 1px solid rgba(124,106,247,.3);
    border-radius: 6px;
    padding: 3px 10px;
    font-size: .8rem;
    margin: 3px 3px 0 0;
    font-family: 'JetBrains Mono', monospace;
  }}

  /* Stats bar */
  .stats {{
    max-width: 900px; margin: 0 auto 2rem;
    display: grid; grid-template-columns: repeat(3, 1fr); gap: 1rem;
  }}
  .stat {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 1.2rem 1.5rem;
    text-align: center;
  }}
  .stat-num {{
    font-size: 2.2rem;
    font-weight: 800;
    font-family: 'JetBrains Mono', monospace;
  }}
  .stat-lbl {{
    font-size: .78rem;
    color: var(--muted);
    margin-top: .25rem;
    text-transform: uppercase;
    letter-spacing: 1px;
  }}

  /* Filter bar */
  .filters {{
    max-width: 900px; margin: 0 auto 1.5rem;
    display: flex; gap: .5rem; flex-wrap: wrap;
  }}
  .filter-btn {{
    background: var(--panel);
    border: 1px solid var(--border);
    color: var(--text);
    padding: .4rem 1rem;
    border-radius: 999px;
    cursor: pointer;
    font-family: 'Syne', sans-serif;
    font-size: .85rem;
    transition: all .2s;
  }}
  .filter-btn:hover, .filter-btn.active {{
    background: var(--accent);
    border-color: var(--accent);
    color: #fff;
  }}

  /* Cards */
  .cards {{ max-width: 900px; margin: 0 auto; }}
  .card {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    margin-bottom: 1rem;
    overflow: hidden;
    transition: border-color .2s;
  }}
  .card:hover {{ border-color: var(--accent); }}
  .card-header {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: .9rem 1.2rem;
    background: rgba(255,255,255,.02);
    border-bottom: 1px solid var(--border);
  }}
  .card-title {{
    font-weight: 700;
    font-size: 1rem;
    letter-spacing: .3px;
  }}
  table tr {{ border-bottom: 1px solid var(--border); }}
  table tr:last-child {{ border-bottom: none; }}
  table td {{ font-size: .88rem; line-height: 1.5; }}

  /* Footer */
  .footer {{
    max-width: 900px; margin: 3rem auto 0;
    text-align: center;
    color: var(--muted);
    font-size: .78rem;
    font-family: 'JetBrains Mono', monospace;
    border-top: 1px solid var(--border);
    padding-top: 1.5rem;
  }}

  @media(max-width:600px) {{
    .stats {{ grid-template-columns: 1fr; }}
  }}
</style>
</head>
<body>

<div class="header">
  <div class="logo">// OSINT PERSONAL IDENTITY SCANNER v2.0</div>
  <h1>Rapport de Scan</h1>
  <div class="meta">📅 {scan_date} &nbsp;·&nbsp; ⏱ {meta['duration_s']}s &nbsp;·&nbsp; {total} résultat(s)</div>
  <div style="margin-top:1rem">{target_tags()}</div>
</div>

<div class="stats">
  <div class="stat">
    <div class="stat-num" style="color:#ff4757">{dangers}</div>
    <div class="stat-lbl">🔴 Alertes critiques</div>
  </div>
  <div class="stat">
    <div class="stat-num" style="color:#ffa502">{warnings_}</div>
    <div class="stat-lbl">⚠️ Avertissements</div>
  </div>
  <div class="stat">
    <div class="stat-num" style="color:#2ed573">{total}</div>
    <div class="stat-lbl">📊 Résultats totaux</div>
  </div>
</div>

<div class="filters">
  <button class="filter-btn active" onclick="filterCards('all')">Tous ({total})</button>
  <button class="filter-btn" onclick="filterCards('danger')" style="color:#ff4757">🔴 Critiques ({dangers})</button>
  <button class="filter-btn" onclick="filterCards('warning')">⚠️ Alertes ({warnings_})</button>
  {"".join(f'<button class="filter-btn" onclick="filterSource(\\"{html_module.escape(s)}\\")">{html_module.escape(s)}</button>' for s in by_source)}
</div>

<div class="cards" id="cards-container">
{cards_html()}
</div>

<div class="footer">
  Généré par OSINT Personal Scanner · Usage personnel uniquement · Respectez le RGPD
</div>

<script>
  function filterCards(sev) {{
    document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
    event.target.classList.add('active');
    document.querySelectorAll('table tr').forEach(row => {{
      if (sev === 'all') {{ row.style.display = ''; return; }}
      const badge = row.querySelector('span');
      row.style.display = (badge && badge.textContent.toLowerCase() === sev) ? '' : 'none';
    }});
  }}
  function filterSource(src) {{
    document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
    event.target.classList.add('active');
    document.querySelectorAll('.card').forEach(card => {{
      const title = card.querySelector('.card-title').textContent;
      card.style.display = (title === src) ? '' : 'none';
    }});
  }}
</script>
</body>
</html>"""

        with open(path, "w", encoding="utf-8") as f:
            f.write(html)


# ════════════════════════════════════════════════════════════════════════════
# Point d'entrée
# ════════════════════════════════════════════════════════════════════════════
async def main():
    parser = argparse.ArgumentParser(
        description="OSINT Personal Identity Scanner v2.0",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples:
  py osint_v2.py --email moi@gmail.com
  py osint_v2.py --phone +33612345678
  py osint_v2.py --name "Jean Dupont"
  py osint_v2.py --name "Jean Dupont" --username jeandupont --deep
  py osint_v2.py --email moi@gmail.com --name "Jean Dupont" --phone +33612345678 --deep
        """
    )
    parser.add_argument("--email",    help="Adresse email cible")
    parser.add_argument("--phone",    help="Téléphone (format international: +33612345678)")
    parser.add_argument("--name",     help='Nom complet (ex: "Jean Dupont")')
    parser.add_argument("--username", help="Username/pseudo (dérivé du nom si absent)")
    parser.add_argument("--deep",     action="store_true",
                        help="Active les modules plus lents (Sherlock, Maigret, Wayback...)")
    args = parser.parse_args()

    if not any([args.email, args.phone, args.name]):
        parser.print_help()
        sys.exit(1)

    print("""
╔═══════════════════════════════════════════════════════╗
║          OSINT PERSONAL IDENTITY SCANNER v2.0         ║
║            Recherche sur soi-même uniquement          ║
╚═══════════════════════════════════════════════════════╝""")

    engine = OSINTEngine(args)
    await engine.run()

if __name__ == "__main__":
    asyncio.run(main())

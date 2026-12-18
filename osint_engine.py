from __future__ import annotations

import asyncio
import base64
import hashlib
import importlib
import json
import os
import pkgutil
import re
import secrets
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from typing import Any, AsyncGenerator, Callable, Dict, List, Optional, Tuple
from urllib.parse import quote, urljoin

import holehe.modules as holehe_modules
import httpx
from bs4 import BeautifulSoup


EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$")

FREE_PROVIDERS = {
    "gmail.com": "Google / Gmail", "googlemail.com": "Google / Gmail",
    "outlook.com": "Microsoft Outlook", "hotmail.com": "Microsoft Hotmail",
    "live.com": "Microsoft Live", "msn.com": "Microsoft MSN",
    "yahoo.com": "Yahoo Mail", "ymail.com": "Yahoo Mail", "rocketmail.com": "Yahoo Mail",
    "icloud.com": "Apple iCloud", "me.com": "Apple iCloud", "mac.com": "Apple iCloud",
    "proton.me": "Proton Mail", "protonmail.com": "Proton Mail", "pm.me": "Proton Mail",
    "tuta.io": "Tuta Mail", "tutanota.com": "Tuta Mail", "zoho.com": "Zoho Mail",
    "aol.com": "AOL Mail", "gmx.com": "GMX Mail", "fastmail.com": "Fastmail",
    "yandex.com": "Yandex Mail", "mail.ru": "Mail.ru", "hey.com": "HEY",
    "duck.com": "DuckDuckGo Email",
}

DISPOSABLE_DOMAINS = {
    "10minutemail.com", "10minutemail.net", "20minutemail.com", "33mail.com",
    "anonbox.net", "burnermail.io", "discard.email", "dispostable.com",
    "dropmail.me", "emailondeck.com", "fakeinbox.com", "getairmail.com",
    "getnada.com", "guerrillamail.com", "guerrillamail.net", "guerrillamail.org",
    "guerrillamailblock.com", "harakirimail.com", "inboxalias.com", "jetable.org",
    "mailcatch.com", "maildrop.cc", "mailexpire.com", "mailforspam.com",
    "mailinator.com", "mailinator.net", "mailnesia.com", "mailnull.com",
    "mailsac.com", "mintemail.com", "mohmal.com", "mytemp.email", "nada.email",
    "sharklasers.com", "spam4.me", "spamgourmet.com", "temp-mail.io",
    "temp-mail.org", "tempail.com", "tempmail.com", "tempmail.dev",
    "tempmail.net", "tempmailo.com", "throwawaymail.com", "trashmail.com",
    "trashmail.net", "yopmail.com", "yopmail.fr", "yopmail.net",
}

ROLE_PREFIXES = {
    "abuse", "admin", "administrator", "billing", "careers", "compliance",
    "contact", "dev", "devops", "finance", "founder", "hello", "help",
    "hostmaster", "hr", "info", "jobs", "legal", "mail", "marketing", "media",
    "news", "noc", "noreply", "no-reply", "office", "ops", "postmaster",
    "press", "privacy", "root", "sales", "security", "service", "support",
    "sysadmin", "team", "tech", "webmaster",
}

DOH_ENDPOINTS = [
    "https://dns.google/resolve",
    "https://cloudflare-dns.com/dns-query",
]

MX_PATTERNS = [
    ("google.com", "Google Workspace / Gmail"),
    ("googlemail.com", "Google Workspace / Gmail"),
    ("outlook.com", "Microsoft 365 / Exchange Online"),
    ("protection.outlook.com", "Microsoft 365 / Exchange Online"),
    ("protonmail.ch", "Proton Mail"),
    ("proton.ch", "Proton Mail"),
    ("zoho.", "Zoho Mail"),
    ("messagingengine.com", "Fastmail"),
    ("mimecast.com", "Mimecast Secure Email"),
    ("pphosted.com", "Proofpoint"),
    ("mx.cloudflare.net", "Cloudflare Email Routing"),
    ("amazonses.com", "Amazon SES"),
    ("yahoodns.net", "Yahoo Mail"),
    ("icloud.com", "Apple iCloud Mail"),
    ("improvmx.com", "ImprovMX"),
    ("forwardemail.net", "ForwardEmail"),
    ("mailgun.org", "Mailgun"),
    ("sendgrid.net", "SendGrid"),
    ("secureserver.net", "GoDaddy Workspace"),
]

HOLEHE_CATEGORY_MAP = {
    "social_media": "Social",
    "medias": "Entertainment",
    "music": "Entertainment",
    "programing": "Developer",
    "software": "Software",
    "productivity": "Work",
    "crm": "Work",
    "company": "Work",
    "jobs": "Work",
    "cms": "Social",
    "learning": "Social",
    "shopping": "Shopping",
    "payment": "Work",
    "crowfunding": "Social",
    "transport": "Shopping",
    "sport": "Social",
    "real_estate": "Shopping",
    "mails": "Domain",
    "notes": "Work",
    "products": "Software",
    "forum": "Social",
    "osint": "Developer",
    "medical": "Social",
    "porn": "Other",
}

STANDARD_CATS = {
    "social_media", "programing", "software", "productivity", "music",
    "shopping", "payment", "company", "cms", "learning", "medias",
    "mails", "notes", "crowfunding", "transport", "sport", "products",
    "crm", "jobs",
}

SKIP_HOLEHE = {"github", "gravatar", "adobe"}  # Handled with dedicated deeper modules

UA_BROWSER = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)


def _discover_holehe_modules() -> List[Tuple[str, str, Callable]]:
    found: List[Tuple[str, str, Callable]] = []
    for mod_info in pkgutil.walk_packages(holehe_modules.__path__, holehe_modules.__name__ + "."):
        if mod_info.ispkg:
            continue
        parts = mod_info.name.split(".")
        if len(parts) < 4:
            continue
        subpkg, fn_name = parts[2], parts[-1]
        if fn_name in SKIP_HOLEHE or subpkg == "porn":
            continue
        try:
            mod = importlib.import_module(mod_info.name)
            fn = getattr(mod, fn_name, None)
            if callable(fn):
                found.append((subpkg, fn_name, fn))
        except Exception:
            continue
    return found


ALL_HOLEHE_MODULES = _discover_holehe_modules()


def validate_email(email: str) -> Tuple[bool, str]:
    cleaned = email.strip().lower()
    if len(cleaned) > 254 or not EMAIL_REGEX.match(cleaned):
        return False, "Invalid email address format."
    local, domain = cleaned.split("@", 1)
    if len(local) > 64 or domain.startswith("-") or domain.endswith("-"):
        return False, "Invalid email local-part or domain."
    return True, cleaned


def _infer_email_pattern(local: str) -> str:
    base = local.split("+", 1)[0]
    if "." in base:
        parts = base.split(".")
        if len(parts) == 2 and len(parts[0]) == 1:
            return "{f}.{last}"
        if len(parts) == 2:
            return "{first}.{last}"
        return "{first}.{middle}.{last}"
    if "_" in base:
        return "{first}_{last}"
    if "-" in base:
        return "{first}-{last}"
    return "{username}" if any(c.isdigit() for c in base) else "{first}"


def analyze_anatomy(email: str, normalize_gmail: bool = False) -> Dict[str, Any]:
    original = email.strip().lower()
    local_raw, domain_raw = original.split("@", 1)
    has_plus = "+" in local_raw
    plus_tag = local_raw.split("+", 1)[1] if has_plus else None

    gmail_canonical = None
    gmail_variants: List[str] = []
    if domain_raw in {"gmail.com", "googlemail.com"}:
        base = local_raw.split("+", 1)[0].replace(".", "")
        gmail_canonical = f"{base}@gmail.com"
        gmail_variants.append(gmail_canonical)
        if len(base) >= 4:
            mid = len(base) // 2
            for v in (
                f"{base[:mid]}.{base[mid:]}@gmail.com",
                f"{base[0]}.{base[1:]}@gmail.com",
                f"{base}@googlemail.com",
            ):
                if v not in gmail_variants:
                    gmail_variants.append(v)

    normalized = original
    if normalize_gmail:
        if gmail_canonical:
            normalized = gmail_canonical
        elif has_plus:
            normalized = f"{local_raw.split('+', 1)[0]}@{domain_raw}"

    norm_local, norm_domain = normalized.split("@", 1)
    base_handle = norm_local.split("+", 1)[0]
    handles: List[str] = []
    for raw in (base_handle, base_handle.replace(".", ""), base_handle.replace(".", "_"), re.sub(r"\d+$", "", base_handle)):
        c = raw.strip("._-")
        if len(c) >= 3 and c not in handles:
            handles.append(c)

    return {
        "original": original,
        "normalized": normalized,
        "localPart": norm_local,
        "domain": norm_domain,
        "provider": FREE_PROVIDERS.get(norm_domain, f"Custom / Corporate ({norm_domain})"),
        "isFree": norm_domain in FREE_PROVIDERS,
        "isDisposable": norm_domain in DISPOSABLE_DOMAINS,
        "isRole": base_handle in ROLE_PREFIXES,
        "hasPlus": has_plus,
        "plusTag": plus_tag,
        "pattern": _infer_email_pattern(norm_local),
        "gmailCanonical": gmail_canonical,
        "gmailVariants": gmail_variants,
        "handles": handles[:4],
        "md5": hashlib.md5(normalized.encode("utf-8")).hexdigest(),
        "sha256": hashlib.sha256(normalized.encode("utf-8")).hexdigest(),
    }


async def _doh_query(client: httpx.AsyncClient, name: str, rtype: str) -> List[Dict[str, Any]]:
    for endpoint in DOH_ENDPOINTS:
        try:
            r = await client.get(endpoint, params={"name": name, "type": rtype}, headers={"Accept": "application/dns-json"}, timeout=5.0)
            if r.status_code == 200:
                return r.json().get("Answer", []) or []
        except Exception:
            continue
    return []


async def _fetch_website_meta(client: httpx.AsyncClient, domain: str, is_free: bool) -> Dict[str, Any]:
    if is_free:
        return {}
    for scheme in ("https", "http"):
        base_url = f"{scheme}://{domain}"
        try:
            r = await client.get(base_url, timeout=5.5, follow_redirects=True, headers={"User-Agent": UA_BROWSER})
            if r.status_code < 400 and "text/html" in r.headers.get("content-type", ""):
                soup = BeautifulSoup(r.text[:100000], "html.parser")
                title = soup.title.string.strip() if soup.title and soup.title.string else None
                desc_tag = soup.find("meta", attrs={"name": re.compile("^description$", re.I)}) or soup.find("meta", attrs={"property": "og:description"})
                desc = desc_tag.get("content", "").strip() if desc_tag else None
                og_img = soup.find("meta", attrs={"property": "og:image"})
                preview = urljoin(str(r.url), og_img["content"].strip()) if og_img and og_img.get("content") else None
                icon_tag = soup.find("link", attrs={"rel": re.compile("icon", re.I)})
                favicon = urljoin(str(r.url), icon_tag["href"].strip()) if icon_tag and icon_tag.get("href") else f"{scheme}://{domain}/favicon.ico"
                return {
                    "url": str(r.url),
                    "title": re.sub(r"\s+", " ", title)[:160] if title else None,
                    "description": re.sub(r"\s+", " ", desc)[:260] if desc else None,
                    "previewImage": preview,
                    "favicon": favicon,
                }
        except Exception:
            continue
    return {}


async def analyze_dns_and_website(client: httpx.AsyncClient, domain: str, is_free: bool) -> Dict[str, Any]:
    mx_ans, txt_ans, dmarc_ans, bimi_ans, a_ans, web = await asyncio.gather(
        _doh_query(client, domain, "MX"),
        _doh_query(client, domain, "TXT"),
        _doh_query(client, f"_dmarc.{domain}", "TXT"),
        _doh_query(client, f"default._bimi.{domain}", "TXT"),
        _doh_query(client, domain, "A"),
        _fetch_website_meta(client, domain, is_free),
    )
    mx_records = []
    for a in mx_ans:
        parts = str(a.get("data", "")).strip().split(None, 1)
        if len(parts) == 2 and parts[0].isdigit():
            mx_records.append({"priority": int(parts[0]), "host": parts[1].rstrip(".")})
        elif parts:
            mx_records.append({"priority": 0, "host": parts[0].rstrip(".")})
    mx_records.sort(key=lambda x: x["priority"])

    joined = " ".join(m["host"].lower() for m in mx_records)
    mail_host = f"Custom ({mx_records[0]['host']})" if mx_records else "No MX Found"
    for pat, label in MX_PATTERNS:
        if pat in joined:
            mail_host = label
            break

    spf = next((str(a.get("data", "")).strip().strip('"') for a in txt_ans if "v=spf1" in str(a.get("data", "")).lower()), None)
    dmarc, dmarc_policy = None, None
    for a in dmarc_ans:
        val = str(a.get("data", "")).strip().strip('"')
        if "v=dmarc1" in val.lower():
            dmarc = val
            m = re.search(r"\bp=([a-z]+)", val, re.I)
            if m:
                dmarc_policy = m.group(1).lower()
            break
    bimi = next((str(a.get("data", "")).strip().strip('"') for a in bimi_ans if "v=bimi1" in str(a.get("data", "")).lower()), None)
    a_records = [str(a.get("data", "")).strip() for a in a_ans if a.get("type") == 1][:6]

    has_mx = len(mx_records) > 0
    if has_mx and spf and dmarc_policy in {"reject", "quarantine"}:
        grade = "A (Strong)"
    elif has_mx and spf and dmarc:
        grade = "B (Good)"
    elif has_mx and (spf or dmarc):
        grade = "C (Partial)"
    elif has_mx:
        grade = "D (Basic MX Only)"
    else:
        grade = "F (No MX)"

    return {
        "domain": domain,
        "hasMx": has_mx,
        "mxRecords": mx_records,
        "mailHost": mail_host,
        "spf": spf,
        "dmarc": dmarc,
        "dmarcPolicy": dmarc_policy,
        "bimi": bimi,
        "aRecords": a_records,
        "grade": grade,
        "website": web,
    }


async def check_gravatar(client: httpx.AsyncClient, anatomy: Dict[str, Any]) -> Dict[str, Any]:
    avatar_url = f"https://www.gravatar.com/avatar/{anatomy['sha256']}?s=256&d=404"
    has_avatar = False
    try:
        r_img = await client.head(avatar_url, timeout=4.5, follow_redirects=True)
        has_avatar = r_img.status_code == 200
    except Exception:
        pass

    try:
        r_j = await client.get(f"https://en.gravatar.com/{anatomy['md5']}.json", headers={"User-Agent": UA_BROWSER}, timeout=5.0)
        if r_j.status_code == 200:
            entries = r_j.json().get("entry") or []
            if entries:
                e = entries[0]
                return {
                    "source": "Gravatar",
                    "category": "Social",
                    "found": True,
                    "url": e.get("profileUrl"),
                    "username": e.get("preferredUsername"),
                    "displayName": e.get("displayName") or (e.get("name") or {}).get("formatted"),
                    "avatar": avatar_url if has_avatar else e.get("thumbnailUrl"),
                    "bio": e.get("aboutMe"),
                    "location": e.get("currentLocation"),
                    "extra": {
                        "verifiedAccounts": [f"{a.get('shortname')}: {a.get('display') or a.get('url')}" for a in (e.get("accounts") or [])],
                        "links": [u.get("value") for u in (e.get("urls") or []) if u.get("value")],
                    },
                }
    except Exception:
        pass

    if has_avatar:
        return {
            "source": "Gravatar",
            "category": "Social",
            "found": True,
            "url": f"https://gravatar.com/{anatomy['sha256']}",
            "avatar": avatar_url,
            "extra": {"note": "Avatar image active (public JSON profile disabled)"},
        }
    return {"source": "Gravatar", "category": "Social", "found": False}


async def check_github(client: httpx.AsyncClient, email: str) -> Dict[str, Any]:
    headers = {"User-Agent": "BehindTheMail-OSINT/2.0", "Accept": "application/vnd.github+json"}
    gh_token = os.getenv("GITHUB_TOKEN", "").strip()
    if gh_token:
        headers["Authorization"] = f"Bearer {gh_token}"

    login = None
    method = "email_search"
    commit_name = None
    commit_repos: List[str] = []

    try:
        r_u = await client.get("https://api.github.com/search/users", params={"q": f"{email} in:email type:user"}, headers=headers, timeout=6.0)
        if r_u.status_code == 200:
            items = [it for it in (r_u.json().get("items") or []) if it.get("type") == "User"]
            if items:
                login = items[0].get("login")

        if not login:
            r_c = await client.get(
                "https://api.github.com/search/commits",
                params={"q": f"author-email:{email}", "per_page": 25},
                headers=headers,
                timeout=7.0,
            )
            if r_c.status_code == 200:
                c_items = r_c.json().get("items") or []
                counts: Counter = Counter()
                name_by_login: Dict[str, str] = {}
                for ci in c_items:
                    lg = (ci.get("author") or {}).get("login")
                    c_name = ((ci.get("commit") or {}).get("author") or {}).get("name")
                    if lg:
                        counts[lg] += 1
                        if c_name and lg not in name_by_login:
                            name_by_login[lg] = c_name
                    elif c_name and not commit_name:
                        commit_name = c_name
                    repo = (ci.get("repository") or {}).get("full_name")
                    if repo and repo not in commit_repos and len(commit_repos) < 6:
                        commit_repos.append(repo)
                if counts:
                    login = counts.most_common(1)[0][0]
                    commit_name = name_by_login.get(login) or commit_name
                    method = "commit_majority_correlation"

        if login:
            r_prof, r_evt, r_repos = await asyncio.gather(
                client.get(f"https://api.github.com/users/{quote(login)}", headers=headers, timeout=5.5),
                client.get(f"https://api.github.com/users/{quote(login)}/events/public", params={"per_page": 1}, headers=headers, timeout=5.5),
                client.get(f"https://api.github.com/users/{quote(login)}/repos", params={"sort": "pushed", "per_page": 1}, headers=headers, timeout=5.5),
            )
            if r_prof.status_code == 200:
                u = r_prof.json()
                candidates = []
                if r_evt.status_code == 200 and isinstance(r_evt.json(), list) and r_evt.json():
                    candidates.append((r_evt.json()[0].get("created_at") or "")[:10])
                if r_repos.status_code == 200 and isinstance(r_repos.json(), list) and r_repos.json():
                    candidates.append((r_repos.json()[0].get("pushed_at") or "")[:10])
                if u.get("updated_at"):
                    candidates.append(str(u.get("updated_at"))[:10])
                last_active = max((c for c in candidates if c), default=None)
                return {
                    "source": "GitHub",
                    "category": "Developer",
                    "found": True,
                    "url": u.get("html_url"),
                    "username": u.get("login"),
                    "displayName": u.get("name") or commit_name,
                    "avatar": u.get("avatar_url"),
                    "bio": u.get("bio"),
                    "location": u.get("location"),
                    "company": u.get("company"),
                    "joined": (u.get("created_at") or "")[:10] or None,
                    "lastActive": last_active,
                    "extra": {
                        "method": method,
                        "repos": u.get("public_repos"),
                        "followers": u.get("followers"),
                        "following": u.get("following"),
                        "type": u.get("type"),
                        "blog": u.get("blog") or None,
                        "twitter": u.get("twitter_username"),
                        "commitRepos": commit_repos,
                    },
                }
    except Exception:
        pass
    return {"source": "GitHub", "category": "Developer", "found": False}


async def check_gitlab(client: httpx.AsyncClient, email: str) -> Dict[str, Any]:
    try:
        r = await client.get("https://gitlab.com/api/v4/users", params={"search": email}, headers={"User-Agent": UA_BROWSER}, timeout=5.5)
        if r.status_code == 200 and isinstance(r.json(), list) and r.json():
            u = r.json()[0]
            return {
                "source": "GitLab",
                "category": "Developer",
                "found": True,
                "url": u.get("web_url"),
                "username": u.get("username"),
                "displayName": u.get("name"),
                "avatar": u.get("avatar_url"),
                "extra": {"state": u.get("state")},
            }
    except Exception:
        pass
    return {"source": "GitLab", "category": "Developer", "found": False}


async def check_microsoft(client: httpx.AsyncClient, email: str) -> Dict[str, Any]:
    try:
        r = await client.post(
            "https://login.microsoftonline.com/common/GetCredentialType",
            json={
                "username": email,
                "isOtherIdpSupported": True,
                "checkPhones": True,
                "isRemoteNGCSupported": True,
                "isCookieBannerShown": False,
                "isFidoSupported": True,
            },
            headers={"User-Agent": UA_BROWSER, "Content-Type": "application/json"},
            timeout=6.0,
        )
        if r.status_code == 200:
            d = r.json()
            code = d.get("IfExistsResult")
            # 0 = exists, 5 = exists in another IdP, 6 = exists both personal & org, 1 = does not exist
            if code in (0, 5, 6):
                ests = d.get("EstsProperties") or {}
                creds = d.get("Credentials") or {}
                domain_type = ests.get("DomainType")
                acc_type = "Work & Personal" if code == 6 else ("Work / Managed M365" if domain_type in (3, 4) else "Personal")
                branding = (ests.get("UserTenantBranding") or [{}])[0] if ests.get("UserTenantBranding") else {}
                return {
                    "source": "Microsoft / Teams",
                    "category": "Work",
                    "found": True,
                    "avatar": branding.get("TileLogo") or branding.get("BannerLogo"),
                    "extra": {
                        "accountType": acc_type,
                        "hasPassword": creds.get("HasPassword"),
                        "ssoOrCert": bool(creds.get("HasCertAuth") or creds.get("FederationRedirectUrl")),
                        "desktopSso": ests.get("DesktopSsoEnabled"),
                    },
                }
    except Exception:
        pass
    return {"source": "Microsoft / Teams", "category": "Work", "found": False}


async def check_adobe(client: httpx.AsyncClient, email: str) -> Dict[str, Any]:
    try:
        r = await client.post(
            "https://auth.services.adobe.com/signin/v2/users/accounts",
            json={"username": email},
            headers={"X-IMS-CLIENTID": "adobedotcom2", "User-Agent": UA_BROWSER, "Content-Type": "application/json"},
            timeout=6.0,
        )
        if r.status_code == 200 and isinstance(r.json(), list) and r.json():
            acc = r.json()[0]
            acc_type = "Personal" if acc.get("type") == "individual" else str(acc.get("type") or "Account").title()
            status = (acc.get("status") or {}).get("code") or "active"
            methods = [m.get("id") for m in (acc.get("authenticationMethods") or []) if m.get("id")]
            images = acc.get("images") or {}
            avatar = images.get("276") or images.get("230") or images.get("138") or images.get("100") or images.get("50")
            # Ignore Adobe's generic default placeholder URL in main avatar priority, keep in card
            is_default_img = bool(avatar and "/default/" in avatar)
            return {
                "source": "Adobe",
                "category": "Software",
                "found": True,
                "url": "https://account.adobe.com",
                "avatar": None if is_default_img else avatar,
                "extra": {
                    "accountType": acc_type,
                    "accountStatus": status.title(),
                    "signInMethods": ", ".join(methods) if methods else None,
                    "hasCustomAvatar": not is_default_img,
                },
            }
    except Exception:
        pass
    return {"source": "Adobe", "category": "Software", "found": False}


_GHUNT_CREDS_CACHE: Dict[str, Any] = {}


def _parse_ghunt_creds(raw_input: str):
    """Build (GHuntCreds, oauth_token) from Base64 creds.m, GHunt Companion JSON, or raw cookies."""
    from ghunt.objects.base import GHuntCreds

    s = raw_input.strip()
    data: Optional[Dict[str, Any]] = None

    # 1. Try JSON directly
    if s.startswith("{"):
        data = json.loads(s)
    else:
        # 2. Try Base64-decoded JSON (creds.m / GHunt Companion format)
        try:
            padded = s + "=" * (-len(s) % 4)
            decoded = base64.b64decode(padded).decode("utf-8")
            if decoded.strip().startswith("{"):
                data = json.loads(decoded)
        except Exception:
            pass

    # 3. Try raw Cookie header string ("SID=...; SAPISID=...; ...")
    if data is None and "=" in s and (";" in s or "SAPISID" in s or "SID" in s):
        cookies = {}
        for part in s.split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                cookies[k.strip()] = v.strip()
        data = {"cookies": cookies, "osids": {}, "android": {}}

    if not isinstance(data, dict):
        raise ValueError("Unrecognized GHunt credential format (expected creds.m base64, GHunt JSON, or cookies).")

    # Normalize flat cookie dict {"SID": ..., "SAPISID": ...} into GHunt schema
    if "cookies" not in data and any(k in data for k in ("SAPISID", "SID", "__Secure-1PSID", "__Secure-3PSID")):
        data = {"cookies": data, "osids": {}, "android": {}}

    creds = GHuntCreds(creds_path=os.path.join(tempfile.gettempdir(), "btm_ghunt_creds.m"))
    creds.cookies = dict(data.get("cookies") or {})
    creds.osids = dict(data.get("osids") or {})
    android = data.get("android") or {}
    if isinstance(android, dict):
        creds.android.master_token = android.get("master_token") or ""
        creds.android.authorization_tokens = dict(android.get("authorization_tokens") or {})
    oauth_token = str(data.get("oauth_token") or "").strip()
    return creds, oauth_token


async def _get_ready_ghunt_creds(gh_client: httpx.AsyncClient, raw_input: str):
    """Parse, exchange oauth_token -> master_token if needed, refresh cookies/OSIDs, and cache.
    IMPORTANT: gh_client MUST have follow_redirects=False (default) because ghunt's check_cookies checks HTTP 302.
    """
    from ghunt.helpers.auth import android_master_auth, check_and_gen, check_cookies, gen_osids

    cache_key = hashlib.sha256(raw_input.strip().encode("utf-8")).hexdigest()[:16]
    if cache_key in _GHUNT_CREDS_CACHE:
        cached = _GHUNT_CREDS_CACHE[cache_key]
        if await check_cookies(gh_client, cached.cookies):
            return cached

    creds, oauth_token = _parse_ghunt_creds(raw_input)
    master_err = None

    if oauth_token and not creds.android.master_token:
        try:
            master_token, _, _, _ = await android_master_auth(gh_client, oauth_token)
            creds.android.master_token = master_token
        except Exception as e:
            master_err = f"{type(e).__name__}: {e}"

    if creds.android.master_token:
        try:
            await check_and_gen(gh_client, creds)
        except Exception as e:
            master_err = f"{type(e).__name__}: {e}"

    cookies_ok = await check_cookies(gh_client, creds.cookies)
    if cookies_ok and not creds.osids:
        try:
            osid_dict = await gen_osids(gh_client, creds.cookies, ["contacts"])
            if isinstance(osid_dict, dict):
                creds.osids.update(osid_dict)
        except Exception:
            pass

    if not cookies_ok:
        raise ValueError(
            f"Google cookies invalid/expired ({master_err or 'CheckCookie returned false'})."
        )

    _GHUNT_CREDS_CACHE[cache_key] = creds
    return creds


async def test_ghunt_credentials(raw_input: str) -> Dict[str, Any]:
    """Validate GHunt credentials and return upgraded creds.m base64 if oauth_token was exchanged."""
    try:
        from ghunt.helpers.auth import check_cookies
    except ImportError:
        return {"ok": False, "error": "ghunt package is not installed on the server."}

    try:
        # Must use default follow_redirects=False for ghunt check_cookies / gen_osids
        async with httpx.AsyncClient(timeout=12.0) as gh_client:
            creds = await _get_ready_ghunt_creds(gh_client, raw_input)
            valid = await check_cookies(gh_client, creds.cookies)
            loaded = bool(creds.are_creds_loaded())
            upgraded_b64 = None
            if creds.android.master_token or (valid and creds.osids):
                payload = {
                    "cookies": creds.cookies,
                    "osids": creds.osids,
                    "android": {
                        "master_token": creds.android.master_token,
                        "authorization_tokens": creds.android.authorization_tokens,
                    },
                }
                upgraded_b64 = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("utf-8")
            ok = bool(valid and (loaded or creds.android.master_token or creds.osids))
            return {
                "ok": ok,
                "has_cookies": bool(creds.cookies),
                "has_osids": bool(creds.osids),
                "has_master_token": bool(creds.android.master_token),
                "are_creds_loaded": loaded,
                "upgraded_creds_m": upgraded_b64,
                "message": (
                    "GHunt Google session active! Upgraded creds placed in box — click Save Settings."
                    if ok
                    else f"Cookies valid={valid}, master_token={bool(creds.android.master_token)}, osids={bool(creds.osids)}."
                ),
            }
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}


async def check_ghunt_google(client: httpx.AsyncClient, email: str, ghunt_creds_override: Optional[str] = None) -> Dict[str, Any]:
    """Use GHunt PeoplePaHttp if GHUNT_CREDS_JSON is configured; otherwise fallback to Holehe/Gmail."""
    creds_env = (ghunt_creds_override or os.getenv("GHUNT_CREDS_JSON", "")).strip()
    if creds_env:
        try:
            from ghunt.apis.peoplepa import PeoplePaHttp

            # GHunt requires follow_redirects=False (default httpx.AsyncClient)
            async with httpx.AsyncClient(timeout=12.0) as gh_client:
                gh_creds = await _get_ready_ghunt_creds(gh_client, creds_env)
                people_api = PeoplePaHttp(gh_creds)
                found, person = await people_api.people_lookup(gh_client, email, params_template="max_details")
            if found and person:
                gaia_id = getattr(person, "personId", None)
                names = getattr(person, "names", None) or {}
                photos = getattr(person, "profilePhotos", None) or {}
                covers = getattr(person, "coverPhotos", None) or {}
                apps = getattr(person, "inAppReachability", None) or {}
                source_ids = getattr(person, "sourceIds", None) or {}

                display_name = None
                for nv in names.values():
                    if getattr(nv, "fullname", None):
                        display_name = nv.fullname
                        break

                photo_url = None
                for pv in photos.values():
                    if getattr(pv, "url", None) and not getattr(pv, "isDefault", False):
                        photo_url = pv.url
                        break
                if not photo_url and photos:
                    first_p = next(iter(photos.values()))
                    photo_url = getattr(first_p, "url", None)

                cover_url = None
                for cv in covers.values():
                    if getattr(cv, "url", None) and not getattr(cv, "isDefault", False):
                        cover_url = cv.url
                        break

                last_updated = None
                for sv in source_ids.values():
                    lu = getattr(sv, "lastUpdated", None)
                    if lu:
                        last_updated = str(lu)[:10]
                        break

                active_apps = [str(k) for k in apps.keys()] if isinstance(apps, dict) else []
                return {
                    "source": "Google (GHunt)",
                    "category": "Social",
                    "found": True,
                    "url": f"https://www.google.com/maps/contrib/{gaia_id}/reviews" if gaia_id else None,
                    "displayName": display_name,
                    "avatar": photo_url,
                    "lastActive": last_updated,
                    "extra": {
                        "gaiaId": gaia_id,
                        "mapsReviews": f"https://www.google.com/maps/contrib/{gaia_id}/reviews" if gaia_id else None,
                        "bannerUrl": cover_url,
                        "googleApps": active_apps[:8] if active_apps else None,
                        "engine": "GHunt Authenticated",
                    },
                }
        except Exception as e:
            ghunt_err = f"{type(e).__name__}: {e}"
        else:
            ghunt_err = None
    else:
        ghunt_err = None

    # Passive fallback via Holehe Google module + Gmail domain signal
    try:
        import holehe.modules.mails.google as g_mod
        out: list = []
        await asyncio.wait_for(g_mod.google(email, client, out), timeout=6.0)
        if out and out[0].get("exists"):
            return {
                "source": "Google",
                "category": "Social",
                "found": True,
                "extra": {
                    "accountStatus": "Google Account Active",
                    "note": "Add GHUNT_CREDS_JSON for Google Profile Photo, Name, Gaia ID & Maps Reviews",
                },
            }
    except Exception:
        pass
    if email.lower().endswith(("@gmail.com", "@googlemail.com")):
        extra = {
            "accountStatus": "Gmail Domain Active (GHunt Creds Required for Photo/Name)",
            "note": "Set GHUNT_CREDS_JSON in Render Env or API & Settings to fetch Google photo, name & Last Active",
        }
        if ghunt_err:
            extra["ghuntError"] = ghunt_err
        return {
            "source": "Google",
            "category": "Social",
            "found": True,
            "extra": extra,
        }
    return {"source": "Google", "category": "Social", "found": False, "extra": {"ghuntError": ghunt_err} if ghunt_err else {}}


async def check_duolingo(client: httpx.AsyncClient, email: str) -> Dict[str, Any]:
    try:
        r = await client.get(
            "https://www.duolingo.com/2017-06-30/users",
            params={"email": email},
            headers={"User-Agent": UA_BROWSER, "Accept": "application/json"},
            timeout=5.5,
        )
        if r.status_code == 200:
            users = r.json().get("users") or []
            if users:
                u = users[0]
                pic = u.get("picture")
                if pic and pic.startswith("//"):
                    pic = "https:" + pic + "/xlarge"
                return {
                    "source": "Duolingo",
                    "category": "Social",
                    "found": True,
                    "url": f"https://www.duolingo.com/profile/{u.get('username')}" if u.get("username") else None,
                    "username": u.get("username"),
                    "displayName": u.get("name"),
                    "avatar": pic,
                    "bio": u.get("bio"),
                    "extra": {
                        "streak": u.get("streak"),
                        "totalXp": u.get("totalXp"),
                        "courses": [c.get("title") for c in (u.get("courses") or []) if c.get("title")][:4],
                    },
                }
    except Exception:
        pass
    return {"source": "Duolingo", "category": "Social", "found": False}


async def check_proton_pgp(client: httpx.AsyncClient, email: str) -> Dict[str, Any]:
    url = f"https://api.protonmail.ch/pks/lookup?op=index&search={quote(email)}"
    try:
        r = await client.get(url, timeout=5.0)
        if r.status_code == 200 and "pub:" in r.text:
            line = next((ln for ln in r.text.splitlines() if ln.startswith("pub:")), "")
            parts = line.split(":")
            created_ts = int(parts[4]) * 1000 if len(parts) > 4 and parts[4].isdigit() else None
            created = datetime.fromtimestamp(created_ts / 1000, tz=timezone.utc).strftime("%Y-%m-%d") if created_ts else None
            return {
                "source": "Proton PGP Keyserver",
                "category": "Domain",
                "found": True,
                "url": url,
                "joined": created,
                "extra": {"fingerprint": parts[1] if len(parts) > 1 else "Published", "keyCreated": created},
            }
    except Exception:
        pass
    return {"source": "Proton PGP Keyserver", "category": "Domain", "found": False}


async def check_openpgp(client: httpx.AsyncClient, email: str) -> Dict[str, Any]:
    url = f"https://keys.openpgp.org/vks/v1/by-email/{quote(email)}"
    try:
        r = await client.get(url, timeout=5.0)
        if r.status_code == 200 and "BEGIN PGP PUBLIC KEY BLOCK" in r.text:
            return {"source": "OpenPGP Keyserver", "category": "Domain", "found": True, "url": url, "extra": {"keyBytes": len(r.text)}}
    except Exception:
        pass
    return {"source": "OpenPGP Keyserver", "category": "Domain", "found": False}


async def check_keybase(client: httpx.AsyncClient, email: str) -> Dict[str, Any]:
    try:
        r = await client.get("https://keybase.io/_/api/1.0/user/lookup.json", params={"email": email}, timeout=5.0)
        if r.status_code == 200 and (r.json().get("status") or {}).get("code") == 0 and r.json().get("them"):
            u = r.json()["them"][0]
            uname = (u.get("basics") or {}).get("username")
            return {
                "source": "Keybase",
                "category": "Social",
                "found": True,
                "url": f"https://keybase.io/{uname}" if uname else None,
                "username": uname,
                "displayName": (u.get("profile") or {}).get("full_name"),
                "bio": (u.get("profile") or {}).get("bio"),
                "location": (u.get("profile") or {}).get("location"),
                "avatar": ((u.get("pictures") or {}).get("primary") or {}).get("url"),
            }
    except Exception:
        pass
    return {"source": "Keybase", "category": "Social", "found": False}


async def check_libravatar(client: httpx.AsyncClient, md5_hash: str) -> Dict[str, Any]:
    url = f"https://seccdn.libravatar.org/avatar/{md5_hash}?s=256&d=404"
    try:
        r = await client.head(url, timeout=4.5, follow_redirects=True)
        if r.status_code == 200:
            return {"source": "Libravatar", "category": "Social", "found": True, "url": url, "avatar": url}
    except Exception:
        pass
    return {"source": "Libravatar", "category": "Social", "found": False}


async def check_breaches(client: httpx.AsyncClient, email: str) -> Dict[str, Any]:
    try:
        r = await client.get("https://api.xposedornot.com/v1/breach-analytics", params={"email": email}, headers={"User-Agent": "BehindTheMail/2.0"}, timeout=9.0)
        if r.status_code == 404 or (r.status_code == 200 and r.json().get("Error") == "Not found"):
            return {"checked": True, "total": 0, "pastes": 0, "riskLabel": "Clean", "riskScore": 0, "dataClasses": [], "breaches": []}
        if r.status_code == 200:
            d = r.json()
            details = (d.get("ExposedBreaches") or {}).get("breaches_details") or []
            data_classes: List[str] = []
            breaches = []
            for b in details:
                classes = [c.strip() for c in str(b.get("xposed_data") or "").split(";") if c.strip()]
                for c in classes:
                    if c not in data_classes:
                        data_classes.append(c)
                breaches.append({
                    "name": b.get("breach") or "Unknown",
                    "domain": b.get("domain"),
                    "date": str(b.get("xposed_date")) if b.get("xposed_date") else None,
                    "records": int(b["xposed_records"]) if str(b.get("xposed_records", "")).isdigit() else None,
                    "industry": b.get("industry"),
                    "exposedData": classes,
                    "passwordRisk": b.get("password_risk"),
                    "verified": str(b.get("verified", "Yes")).lower() == "yes",
                    "details": b.get("details"),
                    "logo": b.get("logo"),
                })
            if not breaches and (d.get("BreachesSummary") or {}).get("site"):
                for name in [s.strip() for s in d["BreachesSummary"]["site"].split(";") if s.strip()]:
                    breaches.append({"name": name, "exposedData": []})
            pastes = int((d.get("PastesSummary") or {}).get("cnt") or 0)
            risk_obj = ((d.get("BreachMetrics") or {}).get("risk") or [{}])[0]
            return {
                "checked": True,
                "total": len(breaches),
                "pastes": pastes,
                "riskLabel": risk_obj.get("risk_label") or ("High" if len(breaches) >= 5 else "Medium" if breaches else "Clean"),
                "riskScore": int(risk_obj.get("risk_score") or min(100, len(breaches) * 14)),
                "dataClasses": data_classes,
                "breaches": breaches,
            }
    except Exception:
        pass
    return {"checked": False, "total": 0, "pastes": 0, "riskLabel": "Unknown", "riskScore": 0, "dataClasses": [], "breaches": [], "note": "Breach API unreachable."}


async def run_holehe_stream(email: str, mode: str) -> AsyncGenerator[Dict[str, Any], None]:
    if mode == "quick":
        return
    mods = ALL_HOLEHE_MODULES if mode == "deep" else [m for m in ALL_HOLEHE_MODULES if m[0] in STANDARD_CATS]
    sem = asyncio.Semaphore(28)
    limits = httpx.Limits(max_connections=45, max_keepalive_connections=15)

    async def _one(subpkg: str, name: str, fn: Callable, client: httpx.AsyncClient) -> Dict[str, Any]:
        out: list = []
        cat = HOLEHE_CATEGORY_MAP.get(subpkg, "Other")
        async with sem:
            try:
                await asyncio.wait_for(fn(email, client, out), timeout=6.5)
            except Exception:
                return {"platform": name.replace("_", " ").title(), "domain": f"{name}.com", "category": cat, "exists": False, "rateLimited": True}
        if not out:
            return {"platform": name.replace("_", " ").title(), "domain": f"{name}.com", "category": cat, "exists": False}
        item = out[0]
        dom = str(item.get("domain") or f"{name}.com")
        return {
            "platform": str(item.get("name") or name).replace("_", " ").title(),
            "domain": dom,
            "category": cat,
            "method": str(item.get("method") or "passive"),
            "exists": bool(item.get("exists", False)),
            "rateLimited": bool(item.get("rateLimit", False)),
            "emailRecovery": item.get("emailrecovery"),
            "phoneNumber": item.get("phoneNumber"),
            "url": f"https://{dom}" if "." in dom else None,
            "details": item.get("others") if isinstance(item.get("others"), dict) else {},
        }

    async with httpx.AsyncClient(timeout=6.5, limits=limits, headers={"User-Agent": UA_BROWSER}, follow_redirects=True) as client:
        tasks = [asyncio.create_task(_one(sub, name, fn, client)) for (sub, name, fn) in mods]
        for coro in asyncio.as_completed(tasks):
            try:
                yield await coro
            except Exception:
                continue


async def pivot_handle(client: httpx.AsyncClient, handle: str) -> List[Dict[str, Any]]:
    h = quote(handle)

    async def _safe(platform: str, url: str, parser: Callable):
        try:
            r = await client.get(url, headers={"User-Agent": UA_BROWSER}, timeout=5.0)
            if r.status_code == 200:
                res = parser(r)
                if res:
                    return {"platform": platform, "found": True, **res}
        except Exception:
            pass
        return {"platform": platform, "found": False}

    checks = [
        _safe("GitHub (Handle)", f"https://api.github.com/users/{h}", lambda r: {"url": r.json().get("html_url"), "avatar": r.json().get("avatar_url"), "meta": f"{r.json().get('public_repos')} repos · {r.json().get('followers')} followers"} if r.json().get("login") else None),
        _safe("Hugging Face", f"https://huggingface.co/api/users/{h}/overview", lambda r: {"url": f"https://huggingface.co/{r.json().get('user')}", "avatar": r.json().get("avatarUrl"), "meta": r.json().get("fullname") or r.json().get("user")} if r.json().get("user") else None),
        _safe("DEV.to", f"https://dev.to/api/users/by_username?url={h}", lambda r: {"url": f"https://dev.to/{r.json().get('username')}", "avatar": r.json().get("profile_image"), "meta": r.json().get("name") or r.json().get("username")} if r.json().get("username") else None),
        _safe("Hacker News", f"https://hacker-news.firebaseio.com/v0/user/{h}.json", lambda r: {"url": f"https://news.ycombinator.com/user?id={r.json().get('id')}", "meta": f"Karma: {r.json().get('karma', 0)}"} if r.json() and r.json().get("id") else None),
        _safe("Chess.com", f"https://api.chess.com/pub/player/{h}", lambda r: {"url": r.json().get("url"), "avatar": r.json().get("avatar"), "meta": "Player profile"} if r.json().get("username") else None),
        _safe("Lichess", f"https://lichess.org/api/user/{h}", lambda r: {"url": r.json().get("url"), "meta": f"{(r.json().get('count') or {}).get('all', 0)} games"} if r.json().get("id") else None),
        _safe("npm Registry", f"https://registry.npmjs.org/-/v1/search?text=maintainer:{h}&size=1", lambda r: {"url": f"https://www.npmjs.com/~{handle}", "meta": f"{r.json().get('total')} package(s)"} if r.json().get("total", 0) > 0 else None),
        _safe("Wikipedia", f"https://en.wikipedia.org/w/api.php?action=query&list=users&ususers={h}&format=json", lambda r: (lambda u: {"url": f"https://en.wikipedia.org/wiki/User:{quote(u['name'])}", "meta": "Registered user"} if u and "missing" not in u else None)((r.json().get("query") or {}).get("users", [None])[0])),
    ]
    return await asyncio.gather(*checks)


async def synthesize(
    anatomy: Dict[str, Any],
    dns: Dict[str, Any],
    profiles: List[Dict[str, Any]],
    accounts: List[Dict[str, Any]],
    breaches: Dict[str, Any],
    pivots: List[Dict[str, Any]],
    gemini_key: Optional[str] = None,
) -> Dict[str, Any]:
    found_profiles = [p for p in profiles if p.get("found")]
    found_accounts = [a for a in accounts if a.get("exists")]
    found_pivots = [p for p in pivots if p.get("found")]

    prio = ["Google (GHunt)", "Gravatar", "GitHub", "Keybase", "Duolingo", "GitLab", "Libravatar"]
    sorted_prof = sorted(
        found_prof := found_profiles,
        key=lambda p: (
            1 if (p["source"] == "GitHub" and (p.get("extra") or {}).get("method") == "commit_majority_correlation") else 0,
            prio.index(p["source"]) if p["source"] in prio else 99,
        ),
    )

    name = avatar = bio = location = company = None
    usernames: List[str] = []
    avatars: List[Dict[str, str]] = []
    locations: List[str] = []
    names: List[str] = []
    links: List[str] = []
    dates: List[Dict[str, str]] = []

    for p in sorted_prof:
        if p.get("displayName"):
            if not name:
                name = p["displayName"]
            if p["displayName"] not in names:
                names.append(p["displayName"])
        if p.get("avatar"):
            if not avatar:
                avatar = p["avatar"]
            avatars.append({"source": p["source"], "url": p["avatar"]})
        if not bio and p.get("bio"):
            bio = p["bio"]
        if p.get("location"):
            if not location:
                location = p["location"]
            if p["location"] not in locations:
                locations.append(p["location"])
        if not company and p.get("company"):
            company = p["company"]
        if p.get("username") and p["username"] not in usernames:
            usernames.append(p["username"])
        if p.get("url") and p["url"] not in links:
            links.append(p["url"])
        if p.get("joined"):
            dates.append({"label": f"{p['source']} Joined", "date": p["joined"]})
        if p.get("lastActive"):
            dates.append({"label": f"{p['source']} Active", "date": p["lastActive"]})

    # Add website link if custom domain
    if (dns.get("website") or {}).get("url"):
        links.append(dns["website"]["url"])

    score = 0
    if breaches["total"] > 0:
        score += min(48, breaches["total"] * 8)
    if breaches["pastes"] > 0:
        score += min(12, breaches["pastes"] * 4)
    if any("password" in c.lower() for c in breaches["dataClasses"]):
        score += 12
    if anatomy["isDisposable"]:
        score += 22
    if not dns["hasMx"]:
        score += 15
    elif not dns["dmarc"]:
        score += 6
    total_found = len(found_prof) + len(found_accounts) + len(found_pivots)
    if total_found >= 8:
        score += 10
    elif total_found >= 3:
        score += 5
    score = max(0, min(100, score))

    level = "High" if score >= 70 else "Moderate" if score >= 35 else "Low" if score > 0 else "Minimal"
    confidence = min(100, (20 if dns["hasMx"] else 5) + min(40, len(found_prof) * 12) + min(30, len(found_accounts) * 4) + (10 if name else 0))

    highlights = []
    if name:
        highlights.append(f"Corroborated identity name: {name}.")
    if usernames:
        highlights.append(f"Associated handle(s): {', '.join('@' + u for u in usernames[:5])}.")
    highlights.append(f"Mail routed via {dns['mailHost']} (Deliverability: {dns['grade']})." if dns["hasMx"] else "No active MX records found on domain.")
    if anatomy["isDisposable"]:
        highlights.append("Domain matches known disposable email patterns.")
    if breaches["total"] > 0:
        highlights.append(f"Indexed in {breaches['total']} data breach(es).")
    else:
        highlights.append("No public breaches detected in XposedOrNot.")
    highlights.append(f"Confirmed {len(found_prof)} direct profile(s), {len(found_accounts)} Holehe platform account(s), and {len(found_pivots)} handle hit(s).")

    recs = []
    if breaches["total"] > 0:
        recs.append("Rotate passwords on breached services and enable app/hardware 2FA.")
    if not dns["dmarc"] and not anatomy["isFree"]:
        recs.append("Domain lacks DMARC enforcement, increasing spoofing exposure.")
    if not recs:
        recs.append("Digital footprint appears clean; maintain unique passwords and MFA.")

    who = name or (f"@{usernames[0]}" if usernames else anatomy["normalized"])
    summary = (
        f"{anatomy['normalized']} resolves to {anatomy['provider']} via {dns['mailHost']}. "
        f"Live correlation linked {who} to {len(found_prof)} direct profile(s), {len(found_accounts)} platform account(s), "
        f"and {breaches['total']} indexed breach(es), yielding a {level} exposure rating ({score}/100)."
    )

    ai_enhanced = False
    key = (gemini_key or os.getenv("GEMINI_API_KEY", "")).strip()
    if key:
        try:
            prompt = (
                "Write a 3-sentence objective OSINT brief using ONLY these verified facts:\n"
                f"Email: {anatomy['normalized']} ({anatomy['provider']})\n"
                f"Mail Host: {dns['mailHost']}, Name: {name or 'Unknown'}, Location: {location or 'Unknown'}\n"
                f"Profiles: {[p['source'] for p in found_prof]}\n"
                f"Accounts ({len(found_accounts)}): {[a['platform'] for a in found_accounts[:15]]}\n"
                f"Breaches: {breaches['total']}, Exposure: {score}/100 ({level})"
            )
            async with httpx.AsyncClient(timeout=8.0) as c:
                r = await c.post(
                    f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={key}",
                    json={"contents": [{"parts": [{"text": prompt}]}]},
                )
                txt = ((((r.json().get("candidates") or [{}])[0].get("content") or {}).get("parts") or [{}])[0].get("text") or "").strip()
                if txt:
                    summary = txt
                    ai_enhanced = True
        except Exception:
            pass

    earliest_joined = min((d["date"] for d in dates if "Joined" in d["label"] or "Created" in d["label"]), default=None)
    latest_activity = max((d["date"] for d in dates if "Active" in d["label"]), default=None)

    return {
        "name": name,
        "avatar": avatar,
        "bio": bio,
        "location": location,
        "company": company,
        "usernames": usernames,
        "names": names,
        "locations": locations,
        "avatars": avatars,
        "links": links[:12],
        "dates": dates,
        "activeSince": earliest_joined,
        "latestActivity": latest_activity,
        "score": score,
        "level": level,
        "confidence": confidence,
        "highlights": highlights,
        "recs": recs,
        "summary": summary,
        "aiEnhanced": ai_enhanced,
    }


async def stream_investigation(
    email: str,
    mode: str = "standard",
    normalize_gmail: bool = False,
    gemini_key: Optional[str] = None,
    ghunt_creds: Optional[str] = None,
) -> AsyncGenerator[Dict[str, Any], None]:
    ok, cleaned = validate_email(email)
    if not ok:
        yield {"event": "error", "data": {"message": cleaned}}
        return

    t0 = time.perf_counter()
    anatomy = analyze_anatomy(cleaned, normalize_gmail=normalize_gmail)
    target = anatomy["normalized"]
    total_holehe = 0 if mode == "quick" else (len(ALL_HOLEHE_MODULES) if mode == "deep" else len([m for m in ALL_HOLEHE_MODULES if m[0] in STANDARD_CATS]))

    yield {"event": "init", "data": {"id": f"lkp_{secrets.token_hex(6)}", "email": target, "mode": mode, "totalHolehe": total_holehe}}
    yield {"event": "anatomy", "data": anatomy}

    async with httpx.AsyncClient(timeout=9.0, follow_redirects=True) as client:
        dns_task = asyncio.create_task(analyze_dns_and_website(client, anatomy["domain"], anatomy["isFree"]))
        breach_task = asyncio.create_task(check_breaches(client, target))
        prof_tasks = {
            "Gravatar": asyncio.create_task(check_gravatar(client, anatomy)),
            "GitHub": asyncio.create_task(check_github(client, target)),
            "GitLab": asyncio.create_task(check_gitlab(client, target)),
            "Microsoft": asyncio.create_task(check_microsoft(client, target)),
            "Adobe": asyncio.create_task(check_adobe(client, target)),
            "Google": asyncio.create_task(check_ghunt_google(client, target, ghunt_creds_override=ghunt_creds)),
            "Duolingo": asyncio.create_task(check_duolingo(client, target)),
            "Proton PGP": asyncio.create_task(check_proton_pgp(client, target)),
            "OpenPGP": asyncio.create_task(check_openpgp(client, target)),
            "Keybase": asyncio.create_task(check_keybase(client, target)),
            "Libravatar": asyncio.create_task(check_libravatar(client, anatomy["md5"])),
        }

        queue: asyncio.Queue = asyncio.Queue()

        async def _pump_holehe():
            async for acc in run_holehe_stream(target, mode):
                await queue.put(("holehe", acc))
            await queue.put(("holehe_done", None))

        holehe_task = asyncio.create_task(_pump_holehe())
        holehe_done = False
        accounts: List[Dict[str, Any]] = []
        profiles: List[Dict[str, Any]] = []
        dns_res: Dict[str, Any] = {}
        breach_res: Dict[str, Any] = {}
        checked_cnt = 0

        pending: Dict[str, asyncio.Task] = {"dns": dns_task, "breaches": breach_task, **{f"p_{k}": t for k, t in prof_tasks.items()}}

        while pending or not holehe_done:
            while not queue.empty():
                kind, payload = queue.get_nowait()
                if kind == "holehe_done":
                    holehe_done = True
                elif kind == "holehe":
                    accounts.append(payload)
                    checked_cnt += 1
                    yield {"event": "account", "data": {"account": payload, "checked": checked_cnt, "total": total_holehe}}

            if not pending and holehe_done:
                break

            wait_set = list(pending.values())
            q_task = asyncio.create_task(queue.get()) if not holehe_done else None
            if q_task:
                wait_set.append(q_task)

            done, _ = await asyncio.wait(wait_set, return_when=asyncio.FIRST_COMPLETED)
            if q_task:
                if q_task in done:
                    kind, payload = q_task.result()
                    if kind == "holehe_done":
                        holehe_done = True
                    elif kind == "holehe":
                        accounts.append(payload)
                        checked_cnt += 1
                        yield {"event": "account", "data": {"account": payload, "checked": checked_cnt, "total": total_holehe}}
                else:
                    q_task.cancel()
                    try:
                        await q_task
                    except asyncio.CancelledError:
                        pass

            for k in list(pending.keys()):
                t = pending[k]
                if t in done:
                    del pending[k]
                    res = t.result()
                    if k == "dns":
                        dns_res = res
                        yield {"event": "dns", "data": dns_res}
                    elif k == "breaches":
                        breach_res = res
                        yield {"event": "breaches", "data": breach_res}
                    else:
                        profiles.append(res)
                        yield {"event": "profile", "data": res}

        if not holehe_task.done():
            await holehe_task

        # Handle pivots on discovered usernames or local-part
        pivot_candidates = [p["username"] for p in profiles if p.get("found") and p.get("username")]
        if not pivot_candidates and mode == "deep":
            pivot_candidates = anatomy["handles"]
        pivot_handle_str = pivot_candidates[0] if pivot_candidates else None
        pivots: List[Dict[str, Any]] = []
        if mode != "quick" and pivot_handle_str:
            pivots = await pivot_handle(client, pivot_handle_str)
            yield {"event": "pivots", "data": {"handle": pivot_handle_str, "pivots": pivots}}

    accounts.sort(key=lambda a: (not a.get("exists"), a.get("platform", "").lower()))
    synthesis = await synthesize(anatomy, dns_res, profiles, accounts, breach_res, pivots, gemini_key=gemini_key)
    duration_ms = int((time.perf_counter() - t0) * 1000)

    final_result = {
        "id": f"lkp_{secrets.token_hex(6)}",
        "email": target,
        "mode": mode,
        "scannedAt": datetime.now(timezone.utc).isoformat(),
        "durationMs": duration_ms,
        "anatomy": anatomy,
        "dns": dns_res,
        "profiles": profiles,
        "accounts": accounts,
        "holeheChecked": len(accounts),
        "holeheFound": sum(1 for a in accounts if a.get("exists")),
        "breaches": breach_res,
        "pivots": pivots,
        "pivotHandle": pivot_handle_str,
        "synthesis": synthesis,
    }
    yield {"event": "complete", "data": final_result}

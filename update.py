import json
import os
import random
import re
import time
import datetime
from collections import Counter, defaultdict
from bs4 import BeautifulSoup
from curl_cffi import requests
from curl_cffi.requests.exceptions import RequestException

# minimum seconds between requests to support.microsoft.com, plus up to 50% jitter
REQUEST_DELAY = float(os.environ.get("KB_REQUEST_DELAY", "3.0"))
# the Wayback Machine is a fallback when Microsoft blocks us, so it is used gently
ARCHIVE_DELAY = float(os.environ.get("KB_ARCHIVE_DELAY", "2.0"))
MAX_ARCHIVE_LOOKUPS = int(os.environ.get("KB_MAX_ARCHIVE_LOOKUPS", "300"))
# the Update Catalog is a separate host with its own throttle
CATALOG_DELAY = float(os.environ.get("KB_CATALOG_DELAY", "2.0"))
CATALOG_DAYS = int(os.environ.get("KB_CATALOG_DAYS", "90"))
CATALOG_MAX_PAGES = int(os.environ.get("KB_CATALOG_MAX_PAGES", "40"))
# monthly Windows titles carry YYYY-MM, so these are searched once per month in the window
CATALOG_MONTHLY = ["Cumulative Update {ym}", "Security Monthly Quality Rollup {ym}",
                   "Security Only Quality Update {ym}", "Servicing Stack Update {ym}"]
# other products have no month in the title, results are newest first so a page or two is enough
CATALOG_STATIC = [
    "Security Update for Microsoft Office", "Security Update for Microsoft Word",
    "Security Update for Microsoft Excel", "Security Update for Microsoft Outlook",
    "Security Update for Microsoft PowerPoint", "Security Update for Microsoft Access",
    "Security Update for Microsoft Visio", "Security Update for SharePoint",
    "Security Update for Exchange Server", "Security Update for Microsoft SQL Server",
    "Cumulative Update for SQL Server",
]
# products beyond Windows and Office, searched once without a version suffix
CATALOG_EXTRA = [
    "Security Update for Microsoft .NET Framework", "Windows Malicious Software Removal Tool",
    "Update for Windows Defender Antivirus", "Security Update for Windows Server",
    "Feature update to Windows", "Security Update for Microsoft Edge",
]
BACKFILL_STATE = "backfill.json"
_last_request = {}
archive_lookups = 0
CATALOG = {}
CAPPED = set()
PAGES_FILE = "pages.json"
PENDING_FILE = "pending.json"
REFRESH_FILE = "refresh.json"
SITEMAPS = ["https://learn.microsoft.com/_sitemaps/officeupdates_en-us_1.xml",
            "https://learn.microsoft.com/_sitemaps/security-updates_en-us_1.xml"]
# catalog-only entries get their release date from the support page until the budget or Microsoft's blocks stop it
MAX_REFRESH = int(os.environ.get("KB_MAX_REFRESH", "100000"))
REFRESH_DAYS = 30

def throttle(key="live", delay=None):
    delay = REQUEST_DELAY if delay is None else delay
    wait = _last_request.get(key, 0.0) + delay * random.uniform(1, 1.5) - time.monotonic()
    if wait > 0:
        time.sleep(wait)
    _last_request[key] = time.monotonic()

SKIPPABLE_REGEX = r"(vulnerabilityresearchadvisories|securitybulletinsummaries|securitybulletins|securityadvisories)\/(199[89]|20[01][0-9]|202[0-4])"
GUID_REGEX = r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
DATE_REGEX = r'(?:(?<!\d)(?P<year>(?:199|20)\d{2})-)?(?P<month>january|february|march|april|may|june|july|august|september|october|november|december)-(?P<date>\d+)(?:-(?P<year2>\d{4})-)?'

def parse_redirect(kb_id, slug):
    m = re.search(DATE_REGEX, slug)
    if m == None:
        return None
    else:
        y  = m.group('year') or m.group('year2')
        d = int(m.group('date'))
        if y == None:
            # if date actually contains the year
            # set date to 1, and set year to date
            if d>1900 and d<2030:
                y = d
                d = 1
            else:
                return None
        if d>31:
            return None
        date_s = f"{d} {m.group('month').title()} {y}"
        date = datetime.datetime.strptime(date_s, "%d %B %Y").strftime("%Y-%m-%d")
        return {
            "date": date,
            # only older slugs end in the article guid
            "uuid": slug[-36:] if re.match(GUID_REGEX, slug[-36:]) else None,
            "slug": slug,
            "url": f"https://support.microsoft.com/help/{kb_id}"
        }

TITLE_DATE_REGEX = r'(January|February|March|April|May|June|July|August|September|October|November|December) (\d{1,2}), (\d{4})'

def parse_release_date(session, kb_id, page_url=None):
    url = page_url or f"https://support.microsoft.com/help/{kb_id}"
    throttle("archive", ARCHIVE_DELAY) if page_url else throttle()
    response = session.get(url, timeout=60 if page_url else 20)
    if not page_url:
        STATUS[str(response.status_code)] += 1
    if response.status_code in (403, 429):
        raise Blocked(url)
    if response.status_code != 200:
        return None
    soup = BeautifulSoup(response.text, features="html5lib")
    meta = soup.find('meta', attrs={'name': 'release-date'})
    # some pages carry a malformed date such as 009/22/2026, fall back to the title for those
    date = parse_date(meta['content'], "%m/%d/%Y") if meta and meta.get('content') else None
    if date:
        return date
    # ms.date is the last edit, so use the date in the title instead
    m = re.search(TITLE_DATE_REGEX, soup.title.get_text() if soup.title else "")
    if m:
        return parse_date(" ".join(m.groups()).replace(",", ""), "%B %d %Y")

def parse_date(text, fmt):
    try:
        return datetime.datetime.strptime(text.strip(), fmt).strftime("%Y-%m-%d")
    except ValueError:
        return None

MAX_CONSECUTIVE_BLOCKS = 25
# stop resolving after this long so data.json is saved before the job timeout
DEADLINE = time.time() + float(os.environ.get("KB_MAX_MINUTES", "50")) * 60

class Blocked(Exception):
    pass

STATUS = Counter()
SOURCES = defaultdict(Counter)

def write_stats():
    lines = ["# Request stats", "", "| Status | Count |", "|---|---|"]
    for code, n in sorted(STATUS.items()):
        lines.append(f"| {code} | {n} |")
    lines += ["", "## Sources by requests", "",
              "| Source | Requested | Added | Via catalog | Via archive | No redirect | Unparsed | Blocked |", "|---|---|---|---|---|---|---|---|"]
    top = sorted(SOURCES.items(), key=lambda x: -x[1]["requested"])[:50]
    for url, c in top:
        lines.append(f"| {url} | {c['requested']} | {c['added']} | {c['via_catalog']} | {c['via_archive']} | {c['no_redirect']} | {c['unparsed']} | {c['blocked']} |")
    with open('stats.md', 'w') as f:
        f.write("\n".join(lines) + "\n")

def get_url_slug(session, kb_id):
    url = f"https://support.microsoft.com/help/{kb_id}"
    for attempt in range(3):
        throttle()
        response = session.head(url, allow_redirects=False, timeout=10)
        STATUS[str(response.status_code)] += 1
        if response.status_code == 429 and attempt < 2:
            # honour Retry-After, capped, before one more try
            time.sleep(min(int(response.headers.get('retry-after', 10) or 10), 60))
        elif response.status_code in (502, 503, 504) and attempt < 2:
            time.sleep(2 ** attempt)
        else:
            break
    if response.status_code in (403, 429):
        raise Blocked(url)
    if 'location' in response.headers:
        l = response.headers['location']
        return l.split('/')[-1]

def parse_slugless(session, kb_id, slug, page_url=None):
    # newer servicing URLs carry no date in the slug, read it from the page
    if kb_id not in slug.lower():
        return None
    date = parse_release_date(session, kb_id, page_url)
    if date is None:
        return None
    return {
        "date": date,
        "uuid": None,
        "slug": slug,
        "url": f"https://support.microsoft.com/help/{kb_id}"
    }

def catalog_months(today=None):
    # every YYYY-MM that overlaps the lookback window, newest first
    today = today or datetime.date.today()
    start = today - datetime.timedelta(days=CATALOG_DAYS)
    months = []
    y, m = today.year, today.month
    while (y, m) >= (start.year, start.month):
        months.append(f"{y}-{m:02d}")
        y, m = (y, m - 1) if m > 1 else (y - 1, 12)
    return months

def catalog_arch(title):
    t = title.lower()
    if "arm64" in t:
        return "arm64"
    if "x64" in t or "64-bit" in t:
        return "x64"
    if "x86" in t or "32-bit" in t:
        return "x86"
    if "itanium" in t:
        return "ia64"
    return "any"

# order of preference for the single uuid field
ARCH_PREFERENCE = ["x64", "any", "x86", "arm64", "ia64"]

def catalog_page(session, query, page):
    throttle("catalog", CATALOG_DELAY)
    r = session.get("https://www.catalog.update.microsoft.com/Search.aspx",
                    params={"q": query, "p": page}, timeout=30)
    STATUS["catalog-" + str(r.status_code)] += 1
    if r.status_code in (403, 429):
        raise Blocked(query)
    if r.status_code != 200:
        return []
    soup = BeautifulSoup(r.text, features="html5lib")
    rows = []
    for tr in soup.find_all("tr", id=re.compile(r"_R\d+$")):
        cells = [td.get_text(" ", strip=True) for td in tr.find_all("td")]
        kb = re.search(r"KB(\d{6,7})", cells[1]) if len(cells) > 4 else None
        if not kb or cells[3].lower().startswith("driver"):
            continue
        try:
            date = datetime.datetime.strptime(cells[4], "%m/%d/%Y").strftime("%Y-%m-%d")
        except ValueError:
            continue
        rows.append((kb.group(1), date, tr["id"].split("_")[0], catalog_arch(cells[1])))
    return rows

def catalog_queries(today=None):
    queries = [t.format(ym=ym) for ym in catalog_months(today) for t in CATALOG_MONTHLY]
    return queries + CATALOG_STATIC + CATALOG_EXTRA

def catalog_query(session, query, cutoff=""):
    # pages one query into CATALOG, True once it is exhausted or older than the cutoff
    for page in range(CATALOG_MAX_PAGES):
        if time.time() > DEADLINE:
            return False
        try:
            rows = catalog_page(session, query, page)
        except (RequestException, Blocked) as e:
            print(f"::warning::catalog {query}: {e}")
            return False
        for kb_id, date, guid, arch in rows:
            # keep the earliest date, as later ones are revisions
            entry = CATALOG.setdefault(kb_id, {"date": date, "arch": {}})
            entry["date"] = min(entry["date"], date)
            entry["arch"].setdefault(arch, set()).add(guid)
        if not rows or all(r[1] < cutoff for r in rows):
            return True
    # the catalog stops at 1000 results, so anything past that is unseen
    print(f"::warning::catalog {query}: hit the {CATALOG_MAX_PAGES} page cap, results may be truncated")
    CAPPED.add(query)
    return True

def catalog_discover(session, today=None):
    # results are newest first, so stop paging once a page is entirely older than the window
    today = today or datetime.date.today()
    cutoff = (today - datetime.timedelta(days=CATALOG_DAYS)).isoformat()
    for query in catalog_queries(today):
        if not catalog_query(session, query, cutoff):
            break
    return CATALOG

def backfill_queries(today=None):
    # every month since the first YYYY-MM titled updates, newest first, then each product by version
    today = today or datetime.date.today()
    y, m = today.year, today.month
    queries = []
    while (y, m) >= (2016, 6):
        queries += [t.format(ym=f"{y}-{m:02d}") for t in CATALOG_MONTHLY]
        y, m = (y, m - 1) if m > 1 else (y - 1, 12)
    versions = ["2007", "2010", "2013", "2016", "2019"]
    # the Office queries exceed the 1000 result cap, so they are split by edition too
    editions = [f"Security Update for Microsoft Office {v} {e}" for v in versions for e in ("32-Bit Edition", "64-Bit Edition")]
    return queries + CATALOG_STATIC + [f"{q} {v}" for q in CATALOG_STATIC for v in versions] + editions + CATALOG_EXTRA

def backfill(session):
    # works through the query plan across runs, remembering finished queries in backfill.json
    try:
        with open(BACKFILL_STATE) as f:
            done = set(json.load(f)["done"])
    except FileNotFoundError:
        done = set()
    pending = [q for q in backfill_queries() if q not in done]
    print(f"Backfill: {len(pending)} queries pending, {len(done)} done")
    for query in pending:
        if not catalog_query(session, query):
            break
        if query not in CAPPED:
            done.add(query)
    with open('data.json') as f:
        kb = json.load(f)
    changed = apply_catalog_uuids(kb)
    for kb_id in CATALOG:
        if kb_id not in kb:
            kb[kb_id] = catalog_entry(kb_id)
            changed += 1
    print(f"Backfill: {changed} entries added or enriched")
    if changed:
        with open('data.json', 'w') as f:
            f.write(json.dumps(kb, indent=2))
    with open(BACKFILL_STATE, 'w') as f:
        f.write(json.dumps({"done": sorted(done)}, indent=1))

def catalog_uuids(kb_id):
    # uuid_<arch> lists every catalog update id for that architecture
    c = CATALOG.get(kb_id)
    if not c:
        return {}
    return {f"uuid_{arch}": sorted(ids) for arch, ids in sorted(c["arch"].items())}

def catalog_preferred_uuid(kb_id):
    c = CATALOG.get(kb_id)
    for arch in ARCH_PREFERENCE:
        if c and arch in c["arch"]:
            return sorted(c["arch"][arch])[0]

def catalog_entry(kb_id):
    # a catalog-only record: no slug as Microsoft was not asked
    c = CATALOG.get(kb_id)
    if not c:
        return None
    return {
        "date": c["date"],
        "uuid": catalog_preferred_uuid(kb_id),
        "slug": None,
        "url": f"https://support.microsoft.com/help/{kb_id}",
        **catalog_uuids(kb_id),
    }

def apply_catalog_uuids(kb):
    # add the catalog ids to entries we hold already, never replacing an article uuid
    n = 0
    for kb_id, entry in kb.items():
        extra = catalog_uuids(kb_id)
        if not extra:
            continue
        before = dict(entry)
        entry.update(extra)
        if not entry.get("uuid"):
            entry["uuid"] = catalog_preferred_uuid(kb_id)
        n += entry != before
    return n

def archive_resolve(session, kb_id):
    # read-only lookup of an existing Wayback snapshot of Microsoft's redirect
    global archive_lookups
    archive_lookups += 1
    try:
        throttle("archive", ARCHIVE_DELAY)
        cdx = session.get(
            "https://web.archive.org/cdx/search/cdx?output=json&limit=-1&fl=timestamp&filter=statuscode:30[12]"
            f"&url=support.microsoft.com/help/{kb_id}", timeout=60)
        STATUS["archive-" + str(cdx.status_code)] += 1
        rows = cdx.json() if cdx.status_code == 200 and cdx.text.strip() else []
        if len(rows) < 2:
            return None
        throttle("archive", ARCHIVE_DELAY)
        r = session.head(f"https://web.archive.org/web/{rows[-1][0]}id_/https://support.microsoft.com/help/{kb_id}",
                         allow_redirects=False, timeout=60)
        loc = r.headers.get('location', '')
        if 'id_/' not in loc:
            return None
        target = loc.split('id_/', 1)[1]
        slug = target.split('/')[-1]
        new_data = parse_redirect(kb_id, slug)
        if not new_data:
            new_data = parse_slugless(session, kb_id, slug, f"https://web.archive.org/web/2id_/{target}")
        return new_data
    except (RequestException, ValueError, Blocked) as e:
        print(f"::warning::archive {kb_id}: {e}")
        return None

MSRC_FILE = "msrc.json"
MSRC_API = "https://api.msrc.microsoft.com/cvrf/v3.0"

def msrc_discover(session):
    # every Patch Tuesday CVRF lists the KBs that fix its CVEs; refetch a month only when it was revised
    state = load_json(MSRC_FILE, {})
    try:
        r = session.get(f"{MSRC_API}/updates", headers={"Accept": "application/json"}, timeout=60)
        r.raise_for_status()
        months = [m for m in r.json()["value"] if m["ID"][:4] >= "2016" and "Mariner" not in (m["DocumentTitle"] or "")]
    except (RequestException, ValueError, KeyError) as e:
        print(f"::warning::msrc index: {e}")
        return {kb for m in state.values() for kb in m["kbs"]}
    # newest months first, as they change the most
    for m in sorted(months, key=lambda m: m["InitialReleaseDate"], reverse=True):
        if state.get(m["ID"], {}).get("rev") == m["CurrentReleaseDate"]:
            continue
        if time.time() > DEADLINE:
            break
        try:
            r = session.get(m["CvrfUrl"], headers={"Accept": "application/json"}, timeout=600)
            r.raise_for_status()
            found = set(re.findall(r"KB(\d{6,7})", r.text)) | set(re.findall(r'"Description":\{"Value":"(\d{6,7})"', r.text))
        except RequestException as e:
            print(f"::warning::msrc {m['ID']}: {e}")
            continue
        state[m["ID"]] = {"rev": m["CurrentReleaseDate"], "kbs": sorted(k for k in found if int(k) >= 500000)}
        save_json(MSRC_FILE, state)
    return {kb for m in state.values() for kb in m["kbs"]}

def kb_sort_key(item):
    # newest KBs have the largest numbers, so they are fetched first
    return -int(item[0]) if item[0].isdigit() else 0

def load_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return default

def save_json(path, data):
    with open(path, 'w') as f:
        f.write(json.dumps(data, indent=1, sort_keys=True))

def refresh_catalog_only(session, kb):
    # catalog dates can be revisions, so ask the support page for the real release date
    state = load_json(REFRESH_FILE, {})
    cutoff = (datetime.date.today() - datetime.timedelta(days=REFRESH_DAYS)).isoformat()
    todo = [k for k, e in sorted(kb.items(), key=kb_sort_key) if e.get("slug") is None and state.get(k, "") < cutoff]
    changed = blocked = 0
    for kb_id in todo[:MAX_REFRESH]:
        if time.time() > DEADLINE or blocked >= MAX_CONSECUTIVE_BLOCKS:
            break
        try:
            slug = get_url_slug(session, kb_id)
            new = slug and (parse_redirect(kb_id, slug) or parse_slugless(session, kb_id, slug))
            blocked = 0
        except Blocked:
            blocked += 1
            continue
        except (RequestException, ValueError) as e:
            print(f"::warning::refresh {kb_id}: {e}")
            continue
        state[kb_id] = datetime.date.today().isoformat()
        if new:
            entry = kb[kb_id]
            entry["date"], entry["slug"], entry["url"] = new["date"], new["slug"], new["url"]
            entry["uuid"] = new["uuid"] or entry.get("uuid")
            changed += 1
    save_json(REFRESH_FILE, state)
    print(f"Refreshed {changed} of {len(todo)} catalog-only entries")
    return changed

def update_mapping(session, kb_ids):
    # kb_ids maps each KB id to the discovery URL that mentioned it
    print(f"Total Count: {len(kb_ids)}")
    kb = None
    updated = False
    with open('data.json', 'r') as f:
        kb = json.load(f)

    i = 0
    blocked = 0
    for kb_id, source in sorted(kb_ids.items(), key=kb_sort_key):
        i=i+1
        if kb_id in kb:
            continue
        if time.time() > DEADLINE:
            print("::warning::time budget reached, saving progress")
            break
        SOURCES[source]["requested"] += 1
        slug = new_data = None
        via_archive = False
        try:
            # once blocked repeatedly, stop asking Microsoft and use the archive
            if blocked >= MAX_CONSECUTIVE_BLOCKS:
                raise Blocked(kb_id)
            slug = get_url_slug(session, kb_id)
            if slug:
                new_data = parse_redirect(kb_id, slug) or parse_slugless(session, kb_id, slug)
            blocked = 0
        except Blocked:
            blocked += 1
            SOURCES[source]["blocked"] += 1
            if blocked == MAX_CONSECUTIVE_BLOCKS:
                print(f"::warning::{blocked} consecutive 403/429 responses, no more direct requests this run")
            # the catalog costs nothing here, the archive is limited by a budget
            if kb_id not in CATALOG:
                if archive_lookups >= MAX_ARCHIVE_LOOKUPS:
                    continue
                new_data = archive_resolve(session, kb_id)
                via_archive = True
                if not new_data:
                    SOURCES[source]["no_archive"] += 1
        except (RequestException, ValueError) as e:
            print(f"::warning::{kb_id}: {e}")
            SOURCES[source]["error"] += 1
            continue
        if not new_data and kb_id in CATALOG:
            new_data = catalog_entry(kb_id)
            via_archive = False
            SOURCES[source]["via_catalog"] += 1
        if new_data:
            updated = True
            kb[kb_id] = new_data
            SOURCES[source]["added"] += 1
            if via_archive:
                SOURCES[source]["via_archive"] += 1
            print(f"Status: {i}/{len(kb_ids)}")
        elif via_archive:
            pass
        elif slug:
            SOURCES[source]["unparsed"] += 1
        else:
            SOURCES[source]["no_redirect"] += 1

    if apply_catalog_uuids(kb):
        updated = True
    if refresh_catalog_only(session, kb):
        updated = True
    if updated:
        with open('data.json', 'w') as f:
            f.write(json.dumps(kb, indent=2))

def fetch_kb_mentions(session, url):
    response = session.get(url, timeout=10)
    soup = BeautifulSoup(response.text, features="html5lib")
    for content_div in soup.find_all('div', class_='content'):
        for a in content_div.find_all('a', href=True):
            l = a['href']
            if l.startswith('https://support.microsoft.com/kb/') or l.startswith('https://support.microsoft.com/help/'):
                yield l.split('/')[4]

def skippable(url):
    m = re.search(SKIPPABLE_REGEX, url)
    if m:
        return True
    return False

def sitemap_pages(session):
    # url -> lastmod for every page in the learn sitemaps
    pages = {}
    for sitemap in SITEMAPS:
        r = session.get(sitemap, timeout=60)
        r.raise_for_status()
        pages.update(re.findall(r"<loc>([^<]+)</loc><lastmod>([^<]*)</lastmod>", r.text))
    return pages

if __name__ == "__main__":
    kbs = {}
    s = requests.Session(impersonate="chrome")
    if os.environ.get("KB_MODE") == "backfill":
        try:
            backfill(s)
        finally:
            write_stats()
        raise SystemExit
    with open('discovery.txt', 'r') as f:
        known = {u.strip() for u in f if u.strip()}
    try:
        lastmod = sitemap_pages(s)
    except RequestException as e:
        print(f"::warning::sitemaps: {e}")
        lastmod = {}
    urls = sorted(known | set(lastmod))
    with open('discovery.txt', 'w') as f:
        f.write("".join(u + "\n" for u in urls))
    # pages unchanged since they were last read cannot have new KBs
    pages = load_json(PAGES_FILE, {})
    for url in urls:
        if skippable(url) or (url in pages and pages[url] == lastmod.get(url, pages[url])):
            continue
        if time.time() > DEADLINE:
            break
        try:
            for kb_id in fetch_kb_mentions(s, url):
                kbs.setdefault(kb_id, url)
            pages[url] = lastmod.get(url, "")
        except RequestException as e:
            print(f"::warning::{url}: {e}")
    save_json(PAGES_FILE, pages)
    # KBs seen earlier that never resolved are retried even if their page is unchanged
    for kb_id, source in load_json(PENDING_FILE, {}).items():
        kbs.setdefault(kb_id, source)
    for kb_id in msrc_discover(s):
        kbs.setdefault(kb_id, "msrc")
    for kb_id in catalog_discover(s):
        kbs.setdefault(kb_id, "catalog")
    try:
        update_mapping(s, kbs)
        # spend whatever budget is left on catalog queries not yet done
        if time.time() < DEADLINE:
            backfill(s)
    finally:
        done = load_json('data.json', {})
        save_json(PENDING_FILE, {k: v for k, v in kbs.items() if k not in done and v not in ("catalog", "msrc")})
        write_stats()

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
REQUEST_DELAY = float(os.environ.get("KB_REQUEST_DELAY", "0.5"))
# the Wayback Machine is a fallback when Microsoft blocks us, so it is used gently
ARCHIVE_DELAY = float(os.environ.get("KB_ARCHIVE_DELAY", "1.0"))
MAX_ARCHIVE_LOOKUPS = int(os.environ.get("KB_MAX_ARCHIVE_LOOKUPS", "300"))
_last_request = {}
archive_lookups = 0

def throttle(key="live", delay=None):
    delay = REQUEST_DELAY if delay is None else delay
    wait = _last_request.get(key, 0.0) + delay * random.uniform(1, 1.5) - time.monotonic()
    if wait > 0:
        time.sleep(wait)
    _last_request[key] = time.monotonic()

SKIPPABLE_REGEX = r"(vulnerabilityresearchadvisories|securitybulletinsummaries|securitybulletins|securityadvisories)\/(199[89]|20[01][0-9]|202[0-4])"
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
            "uuid": slug[-36:],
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
    if meta and meta.get('content'):
        return datetime.datetime.strptime(meta['content'], "%m/%d/%Y").strftime("%Y-%m-%d")
    # ms.date is the last edit, so use the date in the title instead
    m = re.search(TITLE_DATE_REGEX, soup.title.get_text() if soup.title else "")
    if m:
        return datetime.datetime.strptime(" ".join(m.groups()).replace(",", ""), "%B %d %Y").strftime("%Y-%m-%d")

MAX_CONSECUTIVE_BLOCKS = 25

class Blocked(Exception):
    pass

STATUS = Counter()
SOURCES = defaultdict(Counter)

def write_stats():
    lines = ["# Request stats", "", "| Status | Count |", "|---|---|"]
    for code, n in sorted(STATUS.items()):
        lines.append(f"| {code} | {n} |")
    lines += ["", "## Sources by requests", "",
              "| Source | Requested | Added | Via archive | No redirect | Unparsed | Blocked |", "|---|---|---|---|---|---|---|"]
    top = sorted(SOURCES.items(), key=lambda x: -x[1]["requested"])[:50]
    for url, c in top:
        lines.append(f"| {url} | {c['requested']} | {c['added']} | {c['via_archive']} | {c['no_redirect']} | {c['unparsed']} | {c['blocked']} |")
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

def kb_sort_key(item):
    # newest KBs have the largest numbers, so they are fetched first
    return -int(item[0]) if item[0].isdigit() else 0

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
            if archive_lookups >= MAX_ARCHIVE_LOOKUPS:
                if blocked >= MAX_CONSECUTIVE_BLOCKS:
                    print(f"::warning::{blocked} consecutive 403/429 responses and the archive budget is used up, stopping early")
                    break
                continue
            new_data = archive_resolve(session, kb_id)
            via_archive = True
            if not new_data:
                SOURCES[source]["no_archive"] += 1
        except RequestException as e:
            print(f"::warning::{kb_id}: {e}")
            SOURCES[source]["error"] += 1
            continue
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

if __name__ == "__main__":
    kbs = {}
    s = requests.Session(impersonate="chrome")
    with open('discovery.txt', 'r') as f:
        for url in f.readlines():
            url = url.strip()
            if skippable(url):
                continue
            try:
                for kb_id in fetch_kb_mentions(s, url):
                    kbs.setdefault(kb_id, url)
            except RequestException as e:
                print(f"::warning::{url}: {e}")
    try:
        update_mapping(s, kbs)
    finally:
        write_stats()
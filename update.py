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
_last_request = 0.0

def throttle():
    global _last_request
    wait = _last_request + REQUEST_DELAY * random.uniform(1, 1.5) - time.monotonic()
    if wait > 0:
        time.sleep(wait)
    _last_request = time.monotonic()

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

def parse_release_date(session, kb_id):
    url = f"https://support.microsoft.com/help/{kb_id}"
    throttle()
    response = session.get(url, timeout=20)
    STATUS[str(response.status_code)] += 1
    if response.status_code in (403, 429):
        raise Blocked(url)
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
              "| Source | Requested | Added | No redirect | Unparsed | Blocked |", "|---|---|---|---|---|---|"]
    top = sorted(SOURCES.items(), key=lambda x: -x[1]["requested"])[:50]
    for url, c in top:
        lines.append(f"| {url} | {c['requested']} | {c['added']} | {c['no_redirect']} | {c['unparsed']} | {c['blocked']} |")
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

def parse_slugless(session, kb_id, slug):
    # newer servicing URLs carry no date in the slug, read it from the page
    if kb_id not in slug.lower():
        return None
    date = parse_release_date(session, kb_id)
    if date is None:
        return None
    return {
        "date": date,
        "uuid": None,
        "slug": slug,
        "url": f"https://support.microsoft.com/help/{kb_id}"
    }

def update_mapping(session, kb_ids):
    # kb_ids maps each KB id to the discovery URL that mentioned it
    print(f"Total Count: {len(kb_ids)}")
    kb = None
    updated = False
    with open('data.json', 'r') as f:
        kb = json.load(f)

    i = 0
    blocked = 0
    for kb_id, source in kb_ids.items():
        i=i+1
        if kb_id not in kb:
            SOURCES[source]["requested"] += 1
            try:
                slug = get_url_slug(session, kb_id)
                new_data = None
                if slug:
                    new_data = parse_redirect(kb_id, slug) or parse_slugless(session, kb_id, slug)
            except Blocked:
                # a lone 403 only skips this KB, a sustained block stops the run
                blocked += 1
                SOURCES[source]["blocked"] += 1
                if blocked >= MAX_CONSECUTIVE_BLOCKS:
                    print(f"::warning::{blocked} consecutive 403/429 responses, stopping early")
                    break
                continue
            except RequestException as e:
                print(f"::warning::{kb_id}: {e}")
                SOURCES[source]["error"] += 1
                continue
            blocked = 0
            if new_data:
                updated = True
                kb[kb_id] = new_data
                SOURCES[source]["added"] += 1
                print(f"Status: {i}/{len(kb_ids)}")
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
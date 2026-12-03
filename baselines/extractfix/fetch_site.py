"""B2 step 0: fetch what ExtractFix publishes per subject (https://extractfix.github.io).

- site_table.csv (this folder): the results table on the page (subject, id, displayed patch,
  correctness label, bug report, developer fix, raw-data folder).
- third_party/extractfix-site/<name>/{patch,fix_stm.txt,constraints.txt}: the raw data the
  authors published for each generated patch (untrusted data; git-ignored).
Run: python -I fetch_site.py
"""
import csv
import html
import os
import re
import urllib.request

BASE = 'https://extractfix.github.io/'
HERE = os.path.dirname(os.path.abspath(__file__))
RAW = os.path.join(HERE, '../../third_party/extractfix-site')
FILES = ('patch', 'fix_stm.txt', 'constraints.txt')


def get(url):
    req = urllib.request.Request(url, headers={'User-Agent': 'research-repro-script'})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read()


def text(cell):
    return html.unescape(re.sub(r'<[^>]+>', '', cell)).strip()


def href(cell):
    m = re.search(r'href="([^"]+)"', cell)
    return m.group(1) if m else ''


def main():
    page = get(BASE).decode()
    rows = []
    for tr in re.findall(r'<tr[^>]*>(.*?)</tr>', page, re.S):
        tds = re.findall(r'<td[^>]*>(.*?)</td>', tr, re.S)
        if len(tds) < 7:      # one row (bugzilla 2633) has an extra empty cell
            continue
        data = href(tds[6])
        rows.append(dict(subject=text(tds[0]), id=text(tds[1]), correctness=text(tds[3]),
                         bug_report=href(tds[4]), developer_fix=href(tds[5]),
                         data=data.replace('./data/', '') if data else '',
                         displayed_patch=text(tds[2])))
    with open(os.path.join(HERE, 'site_table.csv'), 'w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(f'{len(rows)} rows, {sum(1 for r in rows if r["data"])} with raw data')
    for r in rows:
        if not r['data']:
            continue
        d = os.path.join(RAW, r['data'])
        os.makedirs(d, exist_ok=True)
        for fn in FILES:
            try:
                open(os.path.join(d, fn), 'wb').write(get(f'{BASE}data/{r["data"]}/{fn}'))
            except Exception as e:   # record what is missing instead of failing
                print(f'  {r["data"]}/{fn}: {e}')


if __name__ == '__main__':
    main()

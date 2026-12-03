"""B2: consistency of what ExtractFix reports, before running anything.
- Table 3 (per application, authors' benchmark) recomputed from Table 5 (per CVE).
- Table 5 totals (CFC, patched, correct, distance avg, time avg).
- Table 5 correctness labels vs the labels on extractfix.github.io (site_table.csv).
- Which raw-data files the site actually serves (third_party/extractfix-site, from fetch_site.py).
Writes results/b2/reported_consistency.json. Run: python -I check_reported.py
"""
import csv
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
RES = os.path.join(HERE, '../../results/b2')
SITE_RAW = os.path.join(HERE, '../../third_party/extractfix-site')

# Table 3, second part (authors' benchmark): defects, CFC, T1, T3, patches, correct, avg time (min)
TABLE3 = {'Libtiff': (11, 9, 7, 8, 9, 6, 5.64), 'Binutils': (2, 2, 1, 1, 2, 1, 26.28),
          'Libxml2': (5, 4, 3, 3, 4, 2, 13.80), 'Libjpeg': (4, 3, 1, 2, 3, 2, 12.01),
          'FFmpeg': (2, 2, 1, 1, 2, 2, 8.23), 'Jasper': (2, 2, 1, 1, 2, 1, 1.07),
          'Coreutil': (4, 2, 1, 2, 2, 2, 5.17)}
TABLE5_TOTALS = dict(cfc=24, patched=24, correct=16, distance_avg=4.0, time_avg=9.3)
LABEL = {'Syntactic equivalent': 'Syn Equiv.', 'Semantically equivalent': 'Sem Equiv.',
         'Semantic equivalent': 'Sem Equiv.', 'Plausible': 'Plausible', 'Fail': '-'}


def rows(path):
    return list(csv.DictReader(l for l in open(path) if not l.startswith('#')))


def rank(fl):
    return int(fl[2:]) if fl.startswith('L-') else None


def main():
    t5 = rows(f'{HERE}/paper_table5.csv')
    out = dict(table3_from_table5={}, mismatches=[])
    for app, ref in TABLE3.items():
        rs = [r for r in t5 if r['subject'].startswith(app[:6])]
        ok = [r for r in rs if r['patched'] == 'Y']
        got = (len(rs), sum(r['cfc'] == 'Y' for r in rs),
               sum(rank(r['fl']) == 1 for r in rs), sum((rank(r['fl']) or 99) <= 3 for r in rs),
               len(ok), sum(r['correct'] in ('Syn Equiv.', 'Sem Equiv.') for r in rs),
               round(sum(float(r['time_min']) for r in ok) / len(ok), 2))
        out['table3_from_table5'][app] = dict(paper=ref, recomputed=got)
        for name, a, b in zip(('defects', 'cfc', 'T1', 'T3', 'patches', 'correct', 'avg_time'), ref, got):
            if (abs(a - b) > 0.011) if name == 'avg_time' else a != b:   # 2-decimal rounding
                out['mismatches'].append(f'Table 3 {app} {name}: paper {a}, from Table 5 {b}')
    ok = [r for r in t5 if r['patched'] == 'Y']
    tot = dict(cfc=sum(r['cfc'] == 'Y' for r in t5), patched=len(ok),
               correct=sum(r['correct'] in ('Syn Equiv.', 'Sem Equiv.') for r in t5),
               distance_avg=round(sum(int(r['distance']) for r in ok) / len(ok), 2),
               time_avg=round(sum(float(r['time_min']) for r in ok) / len(ok), 2),
               time_max=max(float(r['time_min']) for r in ok))
    out['table5_totals'] = dict(paper=TABLE5_TOTALS, recomputed=tot)
    for k, v in TABLE5_TOTALS.items():
        if abs(v - tot[k]) > 0.05:
            out['mismatches'].append(f'Table 5 total {k}: paper {v}, recomputed {tot[k]}')
    # labels: paper vs site
    # match on the number: paper and site disagree on 'Bugzilla' vs 'GNUBug' for two coreutils bugs
    num = lambda i: re.sub(r'\D', '', i.split('-', 1)[-1] if i.startswith('CVE') else i)
    site = {num(r['id']): r for r in rows(f'{HERE}/site_table.csv') if r['id']}
    labels = []
    for r in t5:
        s = site.get(num(r['id']))
        sl = LABEL.get(s['correctness'], s['correctness']) if s else None
        labels.append(dict(id=r['id'], site_id=s and s['id'], paper=r['correct'], site=sl,
                           site_data=s and s['data']))
        if s is None:
            out['mismatches'].append(f'{r["id"]}: not on site')
        elif sl != r['correct']:
            out['mismatches'].append(f'{r["id"]}: paper {r["correct"]}, site {s["correctness"]}')
    out['labels'] = labels
    # raw data served by the site
    served = {}
    for r in t5:
        if r['site']:
            d = os.path.join(SITE_RAW, r['site'])
            served[r['id']] = sorted(f for f in os.listdir(d) if os.path.getsize(os.path.join(d, f)) > 0) \
                if os.path.isdir(d) else []
    out['site_raw_files'] = served
    out['patched_without_site_data'] = [r['id'] for r in ok if not r['site']]
    os.makedirs(RES, exist_ok=True)
    json.dump(out, open(f'{RES}/reported_consistency.json', 'w'), indent=1)
    print(json.dumps(dict(mismatches=out['mismatches'], totals=tot,
                          patched_without_site_data=out['patched_without_site_data'],
                          raw_complete=sum(len(v) == 3 for v in served.values()), raw_folders=len(served)),
                     indent=1))


if __name__ == '__main__':
    main()

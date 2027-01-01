from pathlib import Path
import base64,json,collections
priv=Path(__file__).parent/'private'/'saved'
for p in priv.glob('*.jsonl'):
    counts=collections.Counter()
    for line in p.read_text().splitlines():
        ob=json.loads(base64.b64decode(line))
        ty=ob['type']
        if ty not in ('visualization','dashboard','search','index-pattern'):continue
        counts[ty]+=1
        if ty in ('dashboard','index-pattern'): print(ty,ob[ty].get('title','')[:90])
    print(p.stem,counts)

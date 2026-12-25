#!/usr/bin/env python3
"""Read-only collection intake poller with durable local cycle ledger."""
import argparse
import json
from pathlib import Path
import sqlite3
import sys
import time
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from defense.engine import ContractError
from defense.collection_runtime import CycleStore,read_cycle,poll_once,utc_now

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("config","inbox","database"):p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--polls",type=int,default=1);p.add_argument("--interval",type=int,default=30)
    a=p.parse_args()
    if not 1<=a.polls<=10000 or not 1<=a.interval<=3600:p.error("invalid runtime poll bounds")
    failed=False
    try:
        with CycleStore(a.database,read_cycle(a.config)) as store:
            for i in range(a.polls):
                result=poll_once(store,a.inbox,utc_now())
                failed=failed or any(row["status"]=="rejected" for row in result)
                print(json.dumps({"results":result},sort_keys=True),flush=True)
                if i+1<a.polls:time.sleep(a.interval)
    except KeyboardInterrupt:return 130
    except (ContractError, OSError, sqlite3.Error, RecursionError) as exc:
        print("DENIED: "+(str(exc) if isinstance(exc,ContractError) else "runtime_io_error"),file=sys.stderr);return 2
    return 2 if failed else 0

if __name__=="__main__":sys.exit(main())

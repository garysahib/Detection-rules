#!/usr/bin/env python3
"""Reconstruct a bounded as-of enterprise graph from the local ledger."""
import argparse,json,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from defense.engine import ContractError
from defense.collection_runtime import read_cycle
from defense.temporal_graph import historical_graph
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--database",type=Path,required=True);p.add_argument("--config",type=Path,required=True);p.add_argument("--as-of",required=True)
    a=p.parse_args()
    try:r=historical_graph(a.database,read_cycle(a.config),a.as_of)
    except (ContractError,sqlite3.Error,OSError,ValueError,KeyError,RecursionError) as exc:
        print("DENIED: "+(str(exc) if isinstance(exc,ContractError) else "invalid_history_store"),file=sys.stderr);return 2
    print(json.dumps(r,indent=2,sort_keys=True));return 0
if __name__=="__main__":sys.exit(main())

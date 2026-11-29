#!/usr/bin/env python3
"""m4 (PREREG_3.3 §6.2): CFG similarity of the target after removal vs the reference, in the form
   sim = 1 - delta / (|G1| + |G2|),  |G| = number of blocks + number of edges   (form as in Yadegari et al.)
delta [Т2 draft, dev log §9]: cost of the edit path induced by a node assignment (unit costs: node
insertion/deletion, edge insertion/deletion; relabelling free; unlabelled directed graphs).  The
assignment minimises a local cost (Riesen–Bunke-type bipartite matching; scipy linear_sum_assignment):
   substitute i->j : |in_i - in_j| + |out_i - out_j|      delete i : 1 + in_i + out_i     insert j : 1 + in_j + out_j
then the edit path cost is counted exactly for that assignment.  delta is therefore an UPPER BOUND of the
graph edit distance (sim is a lower bound of the GED-based similarity); it is deterministic.
usage: m4.py <cfg1.txt> <cfg2.txt>  (files from irfeat --cfg-out)  -> JSON
"""
import json, sys
import numpy as np
from scipy.optimize import linear_sum_assignment

def read(p):
    L = open(p).read().split("\n"); n = int(L[0].split()[1])
    E = {tuple(map(int, l.split())) for l in L[1:] if l.strip()}
    return n, E

def delta(n1, E1, n2, E2):
    ind1, out1 = np.zeros(n1), np.zeros(n1); ind2, out2 = np.zeros(n2), np.zeros(n2)
    for u, v in E1: out1[u] += 1; ind1[v] += 1
    for u, v in E2: out2[u] += 1; ind2[v] += 1
    BIG = 1e9; N = n1 + n2
    C = np.full((N, N), BIG)
    for i in range(n1):
        for j in range(n2): C[i, j] = abs(ind1[i] - ind2[j]) + abs(out1[i] - out2[j])
        C[i, n2 + i] = 1 + ind1[i] + out1[i]                      # delete i
    for j in range(n2): C[n1 + j, j] = 1 + ind2[j] + out2[j]       # insert j
    C[n1:, n2:] = 0
    r, c = linear_sum_assignment(C)
    m = {i: j for i, j in zip(r, c) if i < n1 and j < n2}
    node_ops = (n1 - len(m)) + (n2 - len(m))
    kept = {(m[u], m[v]) for u, v in E1 if u in m and v in m and (m[u], m[v]) in E2}
    edge_ops = (len(E1) - len(kept)) + (len(E2) - len(kept))
    return node_ops + edge_ops

if __name__ == "__main__":
    n1, E1 = read(sys.argv[1]); n2, E2 = read(sys.argv[2])
    d = delta(n1, E1, n2, E2)
    print(json.dumps({"delta": int(d), "size1": n1 + len(E1), "size2": n2 + len(E2),
                      "sim": 1 - d / ((n1 + len(E1)) + (n2 + len(E2)))}))

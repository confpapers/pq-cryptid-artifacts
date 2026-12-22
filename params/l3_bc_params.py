from math import sqrt
vname = "pq_l3_bc"
deg   = 256
mod   = 8380417
# Combined (b)+(c) for ML-DSA-65 (k=6, l=5, eta=4):
#   kappa=k=6, lam=l=5, ell=k=6 -> r_hw has 17 polys (ternary), (s_1, s_2) has 11 polys (|coeff|<=4)
dim   = (12, 28)
wpart = [list(range(0, 17)), list(range(17, 28))]
wl2   = [sqrt(256 * 17), 4 * sqrt(256 * 11)]
wbin  = [0, 0]
wlinf = 4

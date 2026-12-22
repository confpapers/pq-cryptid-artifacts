from math import sqrt
vname = "pq_l2_bc"
deg   = 256
mod   = 8380417
# Combined (b)+(c) for ML-DSA-44 (k=4, l=4, eta=2):
#   B_0 * r_hw = c_0                       (k = 4 rows)
#   B_1 * r_hw + A_hw * s_1 + s_2 = c_1    (k = 4 rows)
# w = [r_hw (3k+l? wait kappa=k, lam=l, ell=k -> 12 polys, ternary), (s_1, s_2) (8 polys, |coeff|<=2)]
dim   = (8, 20)
wpart = [list(range(0, 12)), list(range(12, 20))]
wl2   = [sqrt(256 * 12), 2 * sqrt(256 * 8)]
wbin  = [0, 0]
wlinf = 2

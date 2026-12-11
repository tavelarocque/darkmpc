//! Malicious mode: verified products and checked openings. Honest runs must
//! verify; each planted cheating server (feature flags) must make an honest
//! run here fail, which scripts/check_planted.sh enforces.

use darkmpc_mpc::*;

fn splitmix(seed: u64) -> impl FnMut() -> u64 {
    let mut s = seed;
    move || {
        s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = s;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

fn views(xs: &[u64], seed: u64) -> [Vec<A>; 3] {
    let mut r = splitmix(seed);
    let mut v: [Vec<A>; 3] = Default::default();
    for &x in xs {
        let s = share_a(x, &mut r);
        for i in 0..3 {
            v[i].push(s[i]);
        }
    }
    v
}

/// FLNW (Eurocrypt 2017) Table 1: N = 2^20 triples at sigma = 40 gives
/// B = C = 3. Our bound implementation must reproduce that.
#[test]
fn bucket_size_matches_paper_example() {
    assert_eq!(bucket_size_for(1 << 20, 40.0), 3);
    // Smaller batches need bigger buckets; the size never drops below 2.
    assert!(bucket_size_for(1000, 40.0) > 3);
    assert!(bucket_size_for(1, 50.0) >= 2);
}

/// Products, comparisons (AND gates) and a checked opening, all verified.
#[test]
fn honest_malicious_run_verifies_and_is_correct() {
    let x: Vec<u64> = (0..40).map(|k| k * 3 + 1).collect();
    let y: Vec<u64> = (0..40).map(|k| 100 - k).collect();
    let (vx, vy) = (views(&x, 1), views(&y, 2));
    let out = run3(false, |p| {
        p.malicious = true;
        let z = p.mul(&vx[p.id], &vy[p.id]);
        let c = p.lt(&vx[p.id], &vy[p.id]);
        let mut all = z;
        all.extend(c);
        p.open_a_safe(&all)
    });
    for r in &out {
        let v = r.as_ref().expect("honest run aborted");
        for k in 0..x.len() {
            assert_eq!(v[k], x[k] * y[k]);
            assert_eq!(v[x.len() + k], (x[k] < y[k]) as u64);
        }
    }
}

/// The verdict is unanimous: all three servers agree on Ok or Abort.
#[test]
fn verify_with_nothing_pending_passes() {
    let out = run3(false, |p| {
        p.malicious = true;
        p.verify()
    });
    assert!(out.iter().all(|r| r.is_ok()));
}

/// Products recorded in semi-honest mode are not recorded (no cost).
#[test]
fn semi_honest_mode_records_nothing() {
    let x = views(&[3, 4], 9);
    let out = run3(false, |p| {
        p.mul(&x[p.id], &x[p.id]);
        p.malicious = true;
        let before = p.net.stats.rounds;
        p.verify().unwrap();
        p.net.stats.rounds - before
    });
    assert!(out.iter().all(|&r| r == 1), "only the verdict round should run");
}

/// The opt-in checksum path verifies honest runs too (and the planted
/// wrong-copy cheat must break it, like the default path).
#[test]
fn checksum_copies_mode_verifies_and_is_correct() {
    let x: Vec<u64> = (0..30).map(|k| k * 7 + 2).collect();
    let y: Vec<u64> = (0..30).map(|k| 90 - k).collect();
    let (vx, vy) = (views(&x, 3), views(&y, 4));
    let out = run3(false, |p| {
        p.malicious = true;
        p.checksum_copies = true;
        let z = p.mul(&vx[p.id], &vy[p.id]);
        let c = p.lt(&vx[p.id], &vy[p.id]);
        let mut all = z;
        all.extend(c);
        p.open_a_safe(&all)
    });
    for r in &out {
        let v = r.as_ref().expect("honest checksum-mode run aborted");
        for k in 0..x.len() {
            assert_eq!(v[k], x[k] * y[k]);
            assert_eq!(v[x.len() + k], (x[k] < y[k]) as u64);
        }
    }
}

/// A corrupt party 1 sends a wrong copy of every rho = x - a summand while
/// recorded products are checked. The honest party that uses that copy must
/// not go on to send anything computed from it: before `Party::poisoned`,
/// the two honest copies of party 1's missing summand of t (opened in the
/// same check, before the verdict) differed by b_0 + sigma, and with its own
/// summands of b that gave y exactly, for every product in the batch. The
/// honest servers aborted, but only after the leak. With poisoning, the
/// party that saw the bad copy sends unpredictable words instead, and the
/// same computation finds nothing. `plant-no-poison` must make this test fail.
#[test]
fn wrong_rho_copy_reveals_nothing_before_the_abort() {
    let mut r = splitmix(99);
    let x: Vec<u64> = (0..50).map(|_| r()).collect();
    let y: Vec<u64> = (0..50).map(|_| r()).collect();
    let probe = attack_product_check(1, false, &x, &y);
    // The attack: y = sigma + b, and b_0 = (copy from prev) - (copy from next) - sigma,
    // so sigma cancels and y = prev - next + b_1 + b_2 (party 1 holds b_1, b_2).
    let recovered = (0..y.len())
        .filter(|&k| {
            let [_, _, b1, b2, _, _, _, _, prev, next, _, _] = probe[k];
            prev.wrapping_sub(next).wrapping_add(b1).wrapping_add(b2) == y[k]
        })
        .count();
    assert_eq!(recovered, 0, "party 1 recovered {recovered} of {} secret values before the abort", y.len());
}

/// Run one batch of products with party 1 attacking the product check
/// (`Party::test_cheat_copies`); the honest servers must abort. Returns party
/// 1's probe, one entry per product.
fn attack_product_check(attack: u8, checksum: bool, x: &[u64], y: &[u64]) -> Vec<[u64; 12]> {
    let (vx, vy) = (views(x, 3), views(y, 4));
    let out = run3(false, |p| {
        p.malicious = true;
        p.checksum_copies = checksum;
        if p.id == 1 {
            p.test_cheat_copies = attack; // only the cheater
        }
        let _ = p.mul(&vx[p.id], &vy[p.id]);
        (p.verify(), std::mem::take(&mut p.test_rho_probe))
    });
    assert!(out[0].0.is_err() && out[2].0.is_err(), "the honest servers must abort");
    assert_eq!(out[1].1.len(), y.len(), "the attack must have run on every product");
    out[1].1.clone()
}

/// The second attack on poisoning: party 1 first sends a wrong copy while the
/// triples' buckets are checked, so party 2 poisons itself; then, while the
/// products are checked, it sends zeros as every copy to party 0. Had party 2
/// filled its openings with zeros, party 0 would see two matching copies
/// (zeros), open rho - rho_2 and sigma - sigma_2, and send party 1 a summand of
/// t computed from them, giving away sigma_2 a_0 + rho_2 b_0, which is a known
/// linear relation between the secret x and y. With unpredictable words, party
/// 0 sees the mismatch before it sends anything computed from them.
/// `plant-poison-zeros` must make this test fail.
#[test]
fn poisoned_party_cannot_be_matched_by_the_cheater() {
    let mut r = splitmix(98);
    let x: Vec<u64> = (0..50).map(|_| r()).collect();
    let y: Vec<u64> = (0..50).map(|_| r()).collect();
    for checksum in [false, true] {
        let probe = attack_product_check(2, checksum, &x, &y);
        // Party 0's copy minus the true summand t_0 = -(t_1 + t_2) is
        // sigma_2 a_0 + rho_2 b_0 - rho'' sigma'' + rho sigma, with rho'' = rho - rho_2.
        // Party 0 sends that copy in full in both modes.
        let related = (0..y.len())
            .filter(|&k| {
                let [a1, a2, b1, b2, rho, sigma, rho2, sigma2, prev, _, tsum, _] = probe[k];
                let (rho_x, sigma_x) = (rho.wrapping_sub(rho2), sigma.wrapping_sub(sigma2));
                let seen = prev
                    .wrapping_add(tsum)
                    .wrapping_add(rho_x.wrapping_mul(sigma_x))
                    .wrapping_sub(rho.wrapping_mul(sigma));
                let a0 = x[k].wrapping_sub(rho).wrapping_sub(a1).wrapping_sub(a2);
                let b0 = y[k].wrapping_sub(sigma).wrapping_sub(b1).wrapping_sub(b2);
                seen == sigma2.wrapping_mul(a0).wrapping_add(rho2.wrapping_mul(b0))
            })
            .count();
        assert_eq!(
            related,
            0,
            "party 1 learned a relation between x and y for {related} of {} products (checksum_copies = {checksum})",
            y.len()
        );
    }
}

/// Attack 1 with `checksum_copies`. Party 1 gets no second copy of its
/// missing summand of t, only party 2's running checksum of it, under a key
/// party 1 shares with party 2. Without poisoning, the checksum minus party
/// 1's own checksum of the copy from party 0 is sum_k r_k (b_1 + b_2 - y)_k
/// (mod 2^64 in its low half), with every r_k known to party 1: one linear
/// relation on y per batch. `plant-no-poison` must make this test fail.
#[test]
fn wrong_rho_copy_reveals_nothing_through_the_checksum() {
    let mut r = splitmix(96);
    let x: Vec<u64> = (0..50).map(|_| r()).collect();
    let y: Vec<u64> = (0..50).map(|_| r()).collect();
    let probe = attack_product_check(1, true, &x, &y);
    let gap = probe[0][11];
    let predicted = (0..y.len()).fold(0u64, |acc, k| {
        let [_, _, b1, b2, _, _, _, _, _, key, _, _] = probe[k];
        acc.wrapping_add(key.wrapping_mul(b1.wrapping_add(b2).wrapping_sub(y[k])))
    });
    assert_ne!(gap, predicted, "party 1 learned a linear relation on y through the checksum");
}

/// Attack 3, on the verified shuffle (mac.rs), which opens a coefficient
/// seed and then w = alpha * sum(beta y) - sum(beta m) before its agreement
/// round. Party 1 sends party 2 a wrong copy of the seed, so party 2 draws
/// beta' instead of beta. Party 1's two copies of its missing summand of w
/// then differ by -sum (beta' - beta) m_0, and with its own summands m_1, m_2
/// of the MACs that gives alpha * sum (beta' - beta) y: a known combination
/// of the shuffled values, scaled by the secret key alpha (which still gives
/// away, for example, whether the combination is even). With poisoning,
/// party 2 sends unpredictable words instead. `plant-no-poison` must make
/// this test fail.
#[test]
fn wrong_seed_copy_reveals_nothing_before_the_abort() {
    let n = 16;
    let mut r = splitmix(95);
    let xs: Vec<u64> = (0..n).map(|_| r()).collect();
    let mut order: Vec<u64> = (0..n as u64).collect();
    for i in (1..n).rev() {
        order.swap(i, (r() % (i as u64 + 1)) as usize);
    }
    let (vx, vr) = (views(&xs, 5), views(&order, 6));
    let out = run3(false, |p| {
        p.malicious = true;
        p.test_mac_probe = Some(Vec::new());
        if p.id == 1 {
            p.test_cheat_copies = 3; // only the cheater
        }
        let mut cols = vec![vx[p.id].clone()];
        let res = p.apply_shared_perm(&vr[p.id], &mut cols);
        (res.is_err(), p.test_mac_probe.take().unwrap_or_default())
    });
    assert!(out[0].0 && out[2].0, "the honest servers must abort");
    // Summand 0 of alpha and of each shuffled value, from each party, then
    // the cheater's beta' - beta, its own part, and the difference of copies.
    let m = (out[0].1.len() - 1) as usize;
    assert!(m > 0 && out[1].1.len() == 1 + m + m + 2, "the attack must have run once");
    let alpha = (0..3).fold(0u128, |a, j| a.wrapping_add(out[j].1[0]));
    let value = |i: usize| (0..3).fold(0u128, |a, j| a.wrapping_add(out[j].1[1 + i]));
    let rest = &out[1].1[1 + m..];
    let (delta, own, diff) = (&rest[..m], rest[m], rest[m + 1]);
    let learned = own.wrapping_sub(diff);
    let combination = (0..m).fold(0u128, |a, i| a.wrapping_add(delta[i].wrapping_mul(value(i))));
    assert_ne!(learned, alpha.wrapping_mul(combination), "party 1 learned alpha times a combination of the values");
}

/// A message of the wrong length. Party 1 sends its first checked opening
/// one word short. Every receive knows the length it expects and fits the
/// message to it, so the honest party that gets the short message sees a
/// mismatch like any other wrong copy, and every server aborts cleanly at
/// the next agreement round. Without that, the honest party computed on a
/// short vector. `plant-no-length-check` must make this test fail.
#[test]
fn short_message_is_a_clean_abort() {
    let x: Vec<u64> = (0..40).map(|k| k * 3 + 1).collect();
    let y: Vec<u64> = (0..40).map(|k| 50 - k).collect();
    let (vx, vy) = (views(&x, 7), views(&y, 8));
    let out = std::thread::scope(|s| {
        s.spawn(|| {
            run3(false, |p| {
                p.malicious = true;
                if p.id == 1 {
                    p.test_cheat_copies = 4; // only the cheater
                }
                let z = p.mul(&vx[p.id], &vy[p.id]);
                p.open_a_safe(&z)
            })
        })
        .join()
    });
    let out = out.expect("an honest server panicked on a short message");
    for (i, r) in out.iter().enumerate() {
        assert!(r.is_err(), "server {i} did not abort after a short message");
    }
}

//! Multi-recipe build-wave stratification and transitive run_exports fixed-point pinch prover.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::json::{as_arr, as_bool, as_str, as_str_vec, to_canonical_json, JsonVal};
use crate::recipe::{is_clauses_sat, quickxplain, Clause};
use crate::sha256::sha256_hex;

pub const MAX_BUILDOUT_RECIPES: usize = 1024;
pub const RECEIPT_SCHEMA_VERSION: &str = "probatio-receipt/v2";

#[derive(Clone, Debug)]
struct RunExportRec {
    pkg: String,
    min_ver: String,
    min_inc: bool,
    max_ver: String,
    max_inc: bool,
    scheme: String,
    strength: String,
    source_pkg: String,
}

#[derive(Clone, Debug)]
struct WaveRecipe {
    id: String,
    name: String,
    outputs: Vec<String>,
    noarch: String,
    abi_tag: String,
    constraints: Vec<Clause>,
    run_exports: Vec<RunExportRec>,
    ignore_run_exports: BTreeSet<String>,
    ignore_run_exports_from: BTreeSet<String>,
}

#[derive(Clone, Debug)]
struct PropClause {
    clause: Clause,
    chain: Vec<String>,
    via_host_from: String,
}

type PropKey = (String, String, String);

fn parse_cp3_minor(abi_tag: &str) -> Option<(u32, bool)> {
    let low = abi_tag.trim().to_ascii_lowercase();
    let rest = low.strip_prefix("cp3")?;
    let (digits, is_ft) = match rest.strip_suffix('t') {
        Some(d) => (d, true),
        None => (rest, false),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let minor = digits.parse::<u32>().ok()?;
    if minor < 13 {
        return None;
    }
    Some((minor, is_ft))
}

fn finalize_waves_receipt(mut base: BTreeMap<String, JsonVal>) -> JsonVal {
    base.insert("ok".to_string(), JsonVal::Bool(true));
    let digest = sha256_hex(to_canonical_json(&JsonVal::Obj(base.clone())).as_bytes());
    base.insert("receipt_sha256".to_string(), JsonVal::Str(digest));
    JsonVal::Obj(base)
}

fn make_waves_resp(
    verdict: &str,
    reason_code: &str,
    input_sha256: &str,
    waves: &[Vec<String>],
    recipe_count: usize,
    mus: &[String],
    witness: BTreeMap<String, JsonVal>,
) -> JsonVal {
    let waves_json: Vec<JsonVal> = waves
        .iter()
        .map(|w| JsonVal::Arr(w.iter().cloned().map(JsonVal::Str).collect()))
        .collect();
    let mus_json: Vec<JsonVal> = mus.iter().cloned().map(JsonVal::Str).collect();

    let mut resp = BTreeMap::new();
    resp.insert(
        "schema_version".to_string(),
        JsonVal::Str(RECEIPT_SCHEMA_VERSION.to_string()),
    );
    resp.insert(
        "input_sha256".to_string(),
        JsonVal::Str(input_sha256.to_string()),
    );
    resp.insert("verdict".to_string(), JsonVal::Str(verdict.to_string()));
    resp.insert(
        "reason_code".to_string(),
        JsonVal::Str(reason_code.to_string()),
    );
    resp.insert("waves".to_string(), JsonVal::Arr(waves_json));
    resp.insert("recipe_count".to_string(), JsonVal::Int(recipe_count as i64));
    resp.insert("mus".to_string(), JsonVal::Arr(mus_json));
    resp.insert("witness".to_string(), JsonVal::Obj(witness));
    finalize_waves_receipt(resp)
}

fn reverse_bfs_can_reach(
    start: &str,
    rev_adj: &BTreeMap<String, Vec<String>>,
    forbidden: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut reached: BTreeSet<String> = BTreeSet::new();
    let mut q: VecDeque<String> = VecDeque::new();
    q.push_back(start.to_string());
    while let Some(node) = q.pop_front() {
        if let Some(preds) = rev_adj.get(&node) {
            for prev in preds {
                if prev.as_str() <= start
                    || forbidden.contains(prev)
                    || reached.contains(prev)
                {
                    continue;
                }
                reached.insert(prev.clone());
                q.push_back(prev.clone());
            }
        }
    }
    reached
}

fn find_lex_minimal_cycle(
    all_ids: &[String],
    adj: &BTreeMap<String, Vec<String>>,
) -> Vec<String> {
    let mut rev_adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for u in all_ids {
        rev_adj.insert(u.clone(), Vec::new());
    }
    for u in all_ids {
        if let Some(vs) = adj.get(u) {
            for v in vs {
                rev_adj.entry(v.clone()).or_default().push(u.clone());
            }
        }
    }
    for list in rev_adj.values_mut() {
        list.sort();
    }

    let mut chosen_start: Option<String> = None;
    for cand in all_ids {
        let mut forb = BTreeSet::new();
        forb.insert(cand.clone());
        let can_reach = reverse_bfs_can_reach(cand, &rev_adj, &forb);
        if let Some(neighbors) = adj.get(cand) {
            for nxt in neighbors {
                if nxt == cand || (nxt > cand && can_reach.contains(nxt)) {
                    chosen_start = Some(cand.clone());
                    break;
                }
            }
        }
        if chosen_start.is_some() {
            break;
        }
    }

    let Some(start) = chosen_start else {
        return Vec::new();
    };

    let mut path: Vec<String> = vec![start.clone()];
    let mut visited: BTreeSet<String> = BTreeSet::new();
    visited.insert(start.clone());
    let mut curr = start.clone();
    let max_steps = all_ids.len() + 1;

    for _ in 0..max_steps {
        let neighbors = adj.get(&curr).map(Vec::as_slice).unwrap_or(&[]);
        if path.len() >= 2 && neighbors.iter().any(|x| x == &start) {
            path.push(start);
            return path;
        }
        if path.len() == 1 && neighbors.iter().any(|x| x == &start) {
            path.push(start);
            return path;
        }
        let can_reach = reverse_bfs_can_reach(&start, &rev_adj, &visited);
        let mut picked: Option<String> = None;
        for nxt in neighbors {
            if nxt > &start && can_reach.contains(nxt) {
                picked = Some(nxt.clone());
                break;
            }
        }
        let Some(next_node) = picked else {
            break;
        };
        path.push(next_node.clone());
        visited.insert(next_node.clone());
        curr = next_node;
    }

    path
}

fn check_group_pinch(props: &[PropClause]) -> Option<(Vec<String>, Vec<String>)> {
    if props.is_empty() {
        return None;
    }
    if props.len() == 1 {
        let p = &props[0];
        let single = [Clause {
            id: p.clause.id.clone(),
            stratum: "PINCH".to_string(),
            pkg: p.clause.pkg.clone(),
            op: p.clause.op.clone(),
            ver: p.clause.ver.clone(),
            scheme: p.clause.scheme.clone(),
            selector: String::new(),
        }];
        if is_clauses_sat(&single) {
            return None;
        }
        return Some((vec![p.clause.id.clone()], p.chain.clone()));
    }

    let mut ordered: Vec<&PropClause> = props.iter().collect();
    ordered.sort_by(|a, b| {
        (&a.clause.id, &a.clause.op, &a.clause.ver).cmp(&(
            &b.clause.id,
            &b.clause.op,
            &b.clause.ver,
        ))
    });

    let norm_clauses: Vec<Clause> = ordered
        .iter()
        .map(|p| Clause {
            id: p.clause.id.clone(),
            stratum: "PINCH".to_string(),
            pkg: p.clause.pkg.clone(),
            op: p.clause.op.clone(),
            ver: p.clause.ver.clone(),
            scheme: p.clause.scheme.clone(),
            selector: String::new(),
        })
        .collect();

    if is_clauses_sat(&norm_clauses) {
        return None;
    }

    let mus_clauses = quickxplain(&norm_clauses);
    let mus_ids: Vec<String> = mus_clauses.into_iter().map(|c| c.id).collect();
    let mus_id_set: BTreeSet<&str> = mus_ids.iter().map(String::as_str).collect();

    let mut best_chain: Option<&Vec<String>> = None;
    for p in &ordered {
        if mus_id_set.contains(p.clause.id.as_str()) {
            best_chain = match best_chain {
                None => Some(&p.chain),
                Some(cur) => {
                    let cmp = p
                        .chain
                        .len()
                        .cmp(&cur.len())
                        .reverse()
                        .then_with(|| p.chain.cmp(cur));
                    if cmp == std::cmp::Ordering::Less {
                        Some(&p.chain)
                    } else {
                        Some(cur)
                    }
                }
            };
        }
    }
    if best_chain.is_none() {
        for p in &ordered {
            best_chain = match best_chain {
                None => Some(&p.chain),
                Some(cur) => {
                    let cmp = p
                        .chain
                        .len()
                        .cmp(&cur.len())
                        .reverse()
                        .then_with(|| p.chain.cmp(cur));
                    if cmp == std::cmp::Ordering::Less {
                        Some(&p.chain)
                    } else {
                        Some(cur)
                    }
                }
            };
        }
    }

    let chain_out = best_chain.cloned().unwrap_or_default();
    Some((mus_ids, chain_out))
}

fn canonicalize_waves_ir(
    obj: &BTreeMap<String, JsonVal>,
) -> (BTreeMap<String, JsonVal>, BTreeSet<String>, bool, Vec<WaveRecipe>) {
    let seeds_set: BTreeSet<String> = as_str_vec(obj, "bootstrap_seeds")
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let require_ft = as_bool(obj, "require_freethread_pairs", false);
    let raw_recipes = as_arr(obj, "recipes");

    let mut clean_recipes_json: Vec<JsonVal> = Vec::with_capacity(raw_recipes.len());
    let mut parsed: Vec<WaveRecipe> = Vec::with_capacity(raw_recipes.len());

    for (idx, item) in raw_recipes.iter().enumerate() {
        let JsonVal::Obj(rm) = item else {
            continue;
        };
        let raw_name = as_str(rm, "name").trim();
        let name = if raw_name.is_empty() {
            format!("recipe_{idx}")
        } else {
            raw_name.to_string()
        };
        let raw_id = as_str(rm, "id").trim();
        let rid = if raw_id.is_empty() {
            name.clone()
        } else {
            raw_id.to_string()
        };
        let raw_ver = as_str(rm, "version");
        let version = if raw_ver.is_empty() {
            "0.1.0".to_string()
        } else {
            raw_ver.to_string()
        };
        let noarch = as_str(rm, "noarch").trim().to_ascii_lowercase();
        let abi_tag = as_str(rm, "abi_tag").trim().to_ascii_lowercase();

        let mut outs_set: BTreeSet<String> = as_str_vec(rm, "outputs")
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if outs_set.is_empty() {
            outs_set.insert(name.clone());
        }
        let outputs: Vec<String> = outs_set.into_iter().collect();

        let mut constraints_json: Vec<JsonVal> = Vec::new();
        let mut constraints: Vec<Clause> = Vec::new();
        for (c_idx, c_val) in as_arr(rm, "constraints").iter().enumerate() {
            let JsonVal::Obj(cm) = c_val else {
                continue;
            };
            let pkg = as_str(cm, "pkg").trim().to_string();
            if pkg.is_empty() {
                continue;
            }
            let raw_stratum = as_str(cm, "stratum");
            let stratum = if raw_stratum.is_empty() {
                "RUN".to_string()
            } else {
                raw_stratum.to_ascii_uppercase()
            };
            let raw_cid = as_str(cm, "id");
            let cid = if raw_cid.is_empty() {
                format!("{rid}:{stratum}:{pkg}:{c_idx}")
            } else {
                raw_cid.to_string()
            };
            let raw_op = as_str(cm, "op");
            let op = if raw_op.is_empty() {
                ">=".to_string()
            } else {
                raw_op.to_string()
            };
            let raw_cver = as_str(cm, "ver");
            let ver = if raw_cver.is_empty() {
                "0".to_string()
            } else {
                raw_cver.to_string()
            };
            let raw_scheme = as_str(cm, "scheme");
            let scheme = if raw_scheme.is_empty() {
                "conda".to_string()
            } else {
                raw_scheme.to_string()
            };

            let mut cj = BTreeMap::new();
            cj.insert("id".to_string(), JsonVal::Str(cid.clone()));
            cj.insert("op".to_string(), JsonVal::Str(op.clone()));
            cj.insert("pkg".to_string(), JsonVal::Str(pkg.clone()));
            cj.insert("scheme".to_string(), JsonVal::Str(scheme.clone()));
            cj.insert("stratum".to_string(), JsonVal::Str(stratum.clone()));
            cj.insert("ver".to_string(), JsonVal::Str(ver.clone()));
            constraints_json.push(JsonVal::Obj(cj));

            constraints.push(Clause {
                id: cid,
                stratum,
                pkg,
                op,
                ver,
                scheme,
                selector: String::new(),
            });
        }

        let mut exports_json: Vec<JsonVal> = Vec::new();
        let mut run_exports: Vec<RunExportRec> = Vec::new();
        for e_val in as_arr(rm, "run_exports") {
            let JsonVal::Obj(em) = e_val else {
                continue;
            };
            let rpkg = as_str(em, "pkg").trim().to_string();
            if rpkg.is_empty() {
                continue;
            }
            let raw_strength = as_str(em, "strength").trim().to_ascii_lowercase();
            let strength = match raw_strength.as_str() {
                "weak" | "strong" | "noarch" => raw_strength,
                _ => "weak".to_string(),
            };
            let min_ver = as_str(em, "min_ver").to_string();
            let min_inc = as_bool(em, "min_inc", true);
            let max_ver = as_str(em, "max_ver").to_string();
            let max_inc = as_bool(em, "max_inc", false);
            let raw_scheme = as_str(em, "scheme");
            let scheme = if raw_scheme.is_empty() {
                "conda".to_string()
            } else {
                raw_scheme.to_string()
            };
            let raw_src = as_str(em, "source_pkg");
            let source_pkg = if raw_src.is_empty() {
                rpkg.clone()
            } else {
                raw_src.to_string()
            };

            let mut ej = BTreeMap::new();
            ej.insert("max_inc".to_string(), JsonVal::Bool(max_inc));
            ej.insert("max_ver".to_string(), JsonVal::Str(max_ver.clone()));
            ej.insert("min_inc".to_string(), JsonVal::Bool(min_inc));
            ej.insert("min_ver".to_string(), JsonVal::Str(min_ver.clone()));
            ej.insert("pkg".to_string(), JsonVal::Str(rpkg.clone()));
            ej.insert("scheme".to_string(), JsonVal::Str(scheme.clone()));
            ej.insert("source_pkg".to_string(), JsonVal::Str(source_pkg.clone()));
            ej.insert("strength".to_string(), JsonVal::Str(strength.clone()));
            exports_json.push(JsonVal::Obj(ej));

            run_exports.push(RunExportRec {
                pkg: rpkg,
                min_ver,
                min_inc,
                max_ver,
                max_inc,
                scheme,
                strength,
                source_pkg,
            });
        }

        let ign_re: BTreeSet<String> = as_str_vec(rm, "ignore_run_exports")
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let ign_from: BTreeSet<String> = as_str_vec(rm, "ignore_run_exports_from")
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let mut rj = BTreeMap::new();
        rj.insert("abi_tag".to_string(), JsonVal::Str(abi_tag.clone()));
        rj.insert("constraints".to_string(), JsonVal::Arr(constraints_json));
        rj.insert("id".to_string(), JsonVal::Str(rid.clone()));
        rj.insert(
            "ignore_run_exports".to_string(),
            JsonVal::Arr(ign_re.iter().cloned().map(JsonVal::Str).collect()),
        );
        rj.insert(
            "ignore_run_exports_from".to_string(),
            JsonVal::Arr(ign_from.iter().cloned().map(JsonVal::Str).collect()),
        );
        rj.insert("name".to_string(), JsonVal::Str(name.clone()));
        rj.insert("noarch".to_string(), JsonVal::Str(noarch.clone()));
        rj.insert(
            "outputs".to_string(),
            JsonVal::Arr(outputs.iter().cloned().map(JsonVal::Str).collect()),
        );
        rj.insert("run_exports".to_string(), JsonVal::Arr(exports_json));
        rj.insert("version".to_string(), JsonVal::Str(version));
        clean_recipes_json.push(JsonVal::Obj(rj));

        parsed.push(WaveRecipe {
            id: rid,
            name,
            outputs,
            noarch,
            abi_tag,
            constraints,
            run_exports,
            ignore_run_exports: ign_re,
            ignore_run_exports_from: ign_from,
        });
    }

    let mut canon = BTreeMap::new();
    canon.insert(
        "bootstrap_seeds".to_string(),
        JsonVal::Arr(seeds_set.iter().cloned().map(JsonVal::Str).collect()),
    );
    canon.insert("cmd".to_string(), JsonVal::Str("prove_waves".to_string()));
    canon.insert("recipes".to_string(), JsonVal::Arr(clean_recipes_json));
    canon.insert(
        "require_freethread_pairs".to_string(),
        JsonVal::Bool(require_ft),
    );

    (canon, seeds_set, require_ft, parsed)
}

fn insert_prop(store: &mut BTreeMap<PropKey, PropClause>, prop: PropClause) -> bool {
    let key = (
        prop.clause.pkg.clone(),
        prop.clause.op.clone(),
        prop.clause.ver.clone(),
    );
    if store.contains_key(&key) {
        return false;
    }
    store.insert(key, prop);
    true
}

pub fn handle_prove_waves(obj: &BTreeMap<String, JsonVal>) -> JsonVal {
    let (canon, bootstrap_seeds, require_ft, mut parsed_list) = canonicalize_waves_ir(obj);
    let input_sha256 = sha256_hex(to_canonical_json(&JsonVal::Obj(canon)).as_bytes());
    let recipe_count = parsed_list.len();

    // Stage 0: Budget cap
    if recipe_count > MAX_BUILDOUT_RECIPES {
        let mut witness = BTreeMap::new();
        witness.insert(
            "max_buildout_recipes".to_string(),
            JsonVal::Int(MAX_BUILDOUT_RECIPES as i64),
        );
        witness.insert("recipe_count".to_string(), JsonVal::Int(recipe_count as i64));
        return make_waves_resp(
            "BLACK",
            "BLACK_WAVE_BUDGET_EXCEEDED",
            &input_sha256,
            &[],
            recipe_count,
            &[],
            witness,
        );
    }

    // Check duplicate recipe IDs before sorting
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    for rec in &parsed_list {
        if !seen_ids.insert(rec.id.clone()) {
            let mut witness = BTreeMap::new();
            witness.insert("abi_tag".to_string(), JsonVal::Str(rec.abi_tag.clone()));
            witness.insert(
                "kind".to_string(),
                JsonVal::Str("duplicate_recipe_id".to_string()),
            );
            witness.insert("package".to_string(), JsonVal::Str(rec.id.clone()));
            witness.insert(
                "producers".to_string(),
                JsonVal::Arr(vec![
                    JsonVal::Str(rec.id.clone()),
                    JsonVal::Str(rec.id.clone()),
                ]),
            );
            return make_waves_resp(
                "BLACK",
                "BLACK_DUPLICATE_OUTPUT_PRODUCER",
                &input_sha256,
                &[],
                recipe_count,
                &[],
                witness,
            );
        }
    }

    parsed_list.sort_by(|a, b| a.id.cmp(&b.id));
    let mut recipe_map: BTreeMap<String, WaveRecipe> = BTreeMap::new();
    let mut all_ids: Vec<String> = Vec::with_capacity(parsed_list.len());
    for rec in &parsed_list {
        all_ids.push(rec.id.clone());
        recipe_map.insert(rec.id.clone(), rec.clone());
    }

    // Stage 1: Map output packages -> producing recipe IDs
    let mut pkg_owners: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for rec in &parsed_list {
        for pkg in &rec.outputs {
            if let Some(existing) = pkg_owners.get(pkg) {
                for (other_abi, other_id) in existing {
                    if other_abi == &rec.abi_tag || other_abi.is_empty() || rec.abi_tag.is_empty() {
                        let mut producers = vec![other_id.clone(), rec.id.clone()];
                        producers.sort();
                        let mut witness = BTreeMap::new();
                        witness.insert("abi_tag".to_string(), JsonVal::Str(rec.abi_tag.clone()));
                        witness.insert(
                            "kind".to_string(),
                            JsonVal::Str("duplicate_output_package".to_string()),
                        );
                        witness.insert("package".to_string(), JsonVal::Str(pkg.clone()));
                        witness.insert(
                            "producers".to_string(),
                            JsonVal::Arr(producers.into_iter().map(JsonVal::Str).collect()),
                        );
                        return make_waves_resp(
                            "BLACK",
                            "BLACK_DUPLICATE_OUTPUT_PRODUCER",
                            &input_sha256,
                            &[],
                            recipe_count,
                            &[],
                            witness,
                        );
                    }
                }
            }
            pkg_owners
                .entry(pkg.clone())
                .or_default()
                .push((rec.abi_tag.clone(), rec.id.clone()));
        }
    }

    // Stage 2: Build intra-buildout dependency edges
    let mut adj_sets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    let mut dep_edges_sets: BTreeMap<String, BTreeSet<(String, String, String)>> = BTreeMap::new();
    for rid in &all_ids {
        adj_sets.insert(rid.clone(), BTreeSet::new());
        in_degree.insert(rid.clone(), 0);
        dep_edges_sets.insert(rid.clone(), BTreeSet::new());
    }
    let mut skipped_bootstrap_pairs: BTreeSet<(String, String)> = BTreeSet::new();

    for v_rec in &parsed_list {
        let req_pairs: BTreeSet<(String, String)> = v_rec
            .constraints
            .iter()
            .map(|c| (c.stratum.clone(), c.pkg.clone()))
            .collect();
        for (stratum, dep_pkg) in req_pairs {
            let Some(owners) = pkg_owners.get(&dep_pkg) else {
                continue;
            };
            let mut matched_producers: Vec<String> = Vec::new();
            if !v_rec.abi_tag.is_empty() {
                for (o_abi, uid) in owners {
                    if o_abi == &v_rec.abi_tag {
                        matched_producers.push(uid.clone());
                    }
                }
                if matched_producers.is_empty() {
                    for (o_abi, uid) in owners {
                        if o_abi.is_empty() {
                            matched_producers.push(uid.clone());
                        }
                    }
                }
            } else {
                for (o_abi, uid) in owners {
                    if o_abi.is_empty() {
                        matched_producers.push(uid.clone());
                    }
                }
                if matched_producers.is_empty() {
                    for (_, uid) in owners {
                        matched_producers.push(uid.clone());
                    }
                }
            }
            matched_producers.sort();

            for u_id in matched_producers {
                if u_id == v_rec.id {
                    continue;
                }
                if bootstrap_seeds.contains(&u_id) || bootstrap_seeds.contains(&dep_pkg) {
                    skipped_bootstrap_pairs.insert((u_id, v_rec.id.clone()));
                    continue;
                }
                let inserted = adj_sets
                    .entry(u_id.clone())
                    .or_default()
                    .insert(v_rec.id.clone());
                if inserted {
                    if let Some(deg) = in_degree.get_mut(&v_rec.id) {
                        *deg += 1;
                    }
                }
                dep_edges_sets
                    .entry(v_rec.id.clone())
                    .or_default()
                    .insert((u_id, dep_pkg.clone(), stratum.clone()));
            }
        }
    }

    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut edge_count = 0usize;
    for (rid, set) in adj_sets {
        edge_count += set.len();
        adj.insert(rid, set.into_iter().collect());
    }
    let mut dep_edges: BTreeMap<String, Vec<(String, String, String)>> = BTreeMap::new();
    for (rid, set) in dep_edges_sets {
        dep_edges.insert(rid, set.into_iter().collect());
    }

    // Stages 3 & 4: Kahn topological wave stratification + lex-minimal cycle witness
    let mut waves: Vec<Vec<String>> = Vec::new();
    let mut in_deg_work = in_degree;
    let mut current_wave: Vec<String> = all_ids
        .iter()
        .filter(|rid| in_deg_work.get(*rid).copied().unwrap_or(0) == 0)
        .cloned()
        .collect();
    current_wave.sort();
    let mut visited_count = 0usize;

    while !current_wave.is_empty() {
        waves.push(current_wave.clone());
        let mut next_wave: Vec<String> = Vec::new();
        for u_id in &current_wave {
            visited_count += 1;
            if let Some(vs) = adj.get(u_id) {
                for v_id in vs {
                    if let Some(deg) = in_deg_work.get_mut(v_id) {
                        *deg = deg.saturating_sub(1);
                        if *deg == 0 {
                            next_wave.push(v_id.clone());
                        }
                    }
                }
            }
        }
        next_wave.sort();
        current_wave = next_wave;
    }

    if visited_count < all_ids.len() {
        let cycle = find_lex_minimal_cycle(&all_ids, &adj);
        let cyc_len = cycle.len().saturating_sub(1) as i64;
        let mut witness = BTreeMap::new();
        witness.insert(
            "cycle".to_string(),
            JsonVal::Arr(cycle.into_iter().map(JsonVal::Str).collect()),
        );
        witness.insert("cycle_length".to_string(), JsonVal::Int(cyc_len));
        return make_waves_resp(
            "BLACK",
            "BLACK_BUILDOUT_CYCLE",
            &input_sha256,
            &[],
            recipe_count,
            &[],
            witness,
        );
    }

    // Stage 5: Monotone least-fixed-point propagation
    let mut eff_host: BTreeMap<String, BTreeMap<PropKey, PropClause>> = BTreeMap::new();
    let mut eff_run: BTreeMap<String, BTreeMap<PropKey, PropClause>> = BTreeMap::new();
    let mut eff_rc: BTreeMap<String, BTreeMap<PropKey, PropClause>> = BTreeMap::new();
    let mut run_pkgs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for rid in &all_ids {
        eff_host.insert(rid.clone(), BTreeMap::new());
        eff_run.insert(rid.clone(), BTreeMap::new());
        eff_rc.insert(rid.clone(), BTreeMap::new());
        run_pkgs.insert(rid.clone(), BTreeSet::new());
    }

    for rec in &parsed_list {
        for c in &rec.constraints {
            let prop = PropClause {
                clause: c.clone(),
                chain: vec![rec.id.clone()],
                via_host_from: String::new(),
            };
            match c.stratum.as_str() {
                "HOST" => {
                    if let Some(m) = eff_host.get_mut(&rec.id) {
                        insert_prop(m, prop);
                    }
                }
                "RUN" => {
                    if let Some(m) = eff_run.get_mut(&rec.id) {
                        insert_prop(m, prop);
                    }
                    if let Some(s) = run_pkgs.get_mut(&rec.id) {
                        s.insert(c.pkg.clone());
                    }
                }
                "RUN_CONSTRAINED" => {
                    if let Some(m) = eff_rc.get_mut(&rec.id) {
                        insert_prop(m, prop);
                    }
                }
                _ => {}
            }
        }
    }

    let max_iters = all_ids.len() + 2;
    let mut fixed_point_iters = 0usize;
    for _ in 0..max_iters {
        fixed_point_iters += 1;
        let mut changed = false;
        for wave in &waves {
            for v_id in wave {
                let Some(v_rec) = recipe_map.get(v_id) else {
                    continue;
                };
                let v_is_noarch = v_rec.noarch == "python" || v_rec.noarch == "generic";
                let edges = dep_edges.get(v_id).map(Vec::as_slice).unwrap_or(&[]);

                for (u_id, dep_pkg, dep_stratum) in edges {
                    let Some(u_rec) = recipe_map.get(u_id) else {
                        continue;
                    };
                    let ignored_from_u = v_rec.ignore_run_exports_from.contains(u_id)
                        || v_rec.ignore_run_exports_from.contains(&u_rec.name)
                        || v_rec.ignore_run_exports_from.contains(dep_pkg);

                    // 5a. Direct strong/weak/noarch run_exports injection from u -> v
                    for re_item in &u_rec.run_exports {
                        if ignored_from_u
                            || v_rec.ignore_run_exports_from.contains(&re_item.source_pkg)
                            || v_rec.ignore_run_exports.contains(&re_item.pkg)
                        {
                            continue;
                        }
                        if v_is_noarch && re_item.strength != "noarch" {
                            continue;
                        }
                        if re_item.strength == "noarch" && !v_is_noarch {
                            continue;
                        }

                        let target_strata: &[&str] =
                            if re_item.strength == "strong" && dep_stratum == "BUILD" {
                                &["HOST", "RUN"]
                            } else if dep_stratum == "HOST" {
                                &["RUN"]
                            } else {
                                continue;
                            };

                        for &target_s in target_strata {
                            if target_s == "RUN" {
                                if let Some(rp) = run_pkgs.get_mut(v_id) {
                                    if rp.insert(re_item.pkg.clone()) {
                                        changed = true;
                                    }
                                }
                            }
                            if !re_item.min_ver.is_empty() {
                                let op = if re_item.min_inc { ">=" } else { ">" };
                                let cid = format!(
                                    "wave_re:{u_id}->{v_id}:{target_s}:{}:min",
                                    re_item.pkg
                                );
                                let cl = Clause {
                                    id: cid,
                                    stratum: target_s.to_string(),
                                    pkg: re_item.pkg.clone(),
                                    op: op.to_string(),
                                    ver: re_item.min_ver.clone(),
                                    scheme: re_item.scheme.clone(),
                                    selector: String::new(),
                                };
                                let prop = PropClause {
                                    clause: cl,
                                    chain: vec![u_id.clone(), v_id.clone()],
                                    via_host_from: if target_s == "HOST" {
                                        u_id.clone()
                                    } else {
                                        String::new()
                                    },
                                };
                                let target_map = if target_s == "HOST" {
                                    eff_host.get_mut(v_id)
                                } else {
                                    eff_run.get_mut(v_id)
                                };
                                if let Some(m) = target_map {
                                    if insert_prop(m, prop) {
                                        changed = true;
                                    }
                                }
                            }
                            if !re_item.max_ver.is_empty() {
                                let op = if re_item.max_inc { "<=" } else { "<" };
                                let cid = format!(
                                    "wave_re:{u_id}->{v_id}:{target_s}:{}:max",
                                    re_item.pkg
                                );
                                let cl = Clause {
                                    id: cid,
                                    stratum: target_s.to_string(),
                                    pkg: re_item.pkg.clone(),
                                    op: op.to_string(),
                                    ver: re_item.max_ver.clone(),
                                    scheme: re_item.scheme.clone(),
                                    selector: String::new(),
                                };
                                let prop = PropClause {
                                    clause: cl,
                                    chain: vec![u_id.clone(), v_id.clone()],
                                    via_host_from: if target_s == "HOST" {
                                        u_id.clone()
                                    } else {
                                        String::new()
                                    },
                                };
                                let target_map = if target_s == "HOST" {
                                    eff_host.get_mut(v_id)
                                } else {
                                    eff_run.get_mut(v_id)
                                };
                                if let Some(m) = target_map {
                                    if insert_prop(m, prop) {
                                        changed = true;
                                    }
                                }
                            }
                        }
                    }

                    // Snapshot u's effective RUN constraints in sorted PropKey order
                    let u_run_snapshot: Vec<PropClause> = eff_run
                        .get(u_id)
                        .map(|m| m.values().cloned().collect())
                        .unwrap_or_default();

                    // 5b. Propagate u's effective RUN constraints into v's HOST (when u in HOST)
                    if dep_stratum == "HOST" {
                        for prop_u in &u_run_snapshot {
                            let cu = &prop_u.clause;
                            if cu.op == ">=" && cu.ver == "0" {
                                continue;
                            }
                            let mut new_chain = prop_u.chain.clone();
                            new_chain.push(v_id.clone());
                            let chain_str = new_chain.join("->");
                            let cid = format!(
                                "wave_prop:{chain_str}:HOST:{}:{}{}",
                                cu.pkg, cu.op, cu.ver
                            );
                            let cl = Clause {
                                id: cid,
                                stratum: "HOST".to_string(),
                                pkg: cu.pkg.clone(),
                                op: cu.op.clone(),
                                ver: cu.ver.clone(),
                                scheme: cu.scheme.clone(),
                                selector: String::new(),
                            };
                            let prop_v = PropClause {
                                clause: cl,
                                chain: new_chain,
                                via_host_from: u_id.clone(),
                            };
                            if let Some(m) = eff_host.get_mut(v_id) {
                                if insert_prop(m, prop_v) {
                                    changed = true;
                                }
                            }
                        }
                    }

                    // 5c. Propagate u's effective RUN constraints into v's RUN closure
                    let v_run_set = run_pkgs.get(v_id);
                    let u_in_v_run = (dep_stratum == "RUN")
                        || (!ignored_from_u
                            && v_run_set.is_some_and(|rp| {
                                u_rec.outputs.iter().any(|out_pkg| rp.contains(out_pkg))
                            }));
                    if u_in_v_run {
                        for prop_u in &u_run_snapshot {
                            let cu = &prop_u.clause;
                            if cu.op == ">=" && cu.ver == "0" {
                                continue;
                            }
                            if dep_stratum != "RUN"
                                && (ignored_from_u || v_rec.ignore_run_exports.contains(&cu.pkg))
                            {
                                continue;
                            }
                            let mut new_chain = prop_u.chain.clone();
                            new_chain.push(v_id.clone());
                            let chain_str = new_chain.join("->");
                            let cid = format!(
                                "wave_prop:{chain_str}:RUN:{}:{}{}",
                                cu.pkg, cu.op, cu.ver
                            );
                            let cl = Clause {
                                id: cid,
                                stratum: "RUN".to_string(),
                                pkg: cu.pkg.clone(),
                                op: cu.op.clone(),
                                ver: cu.ver.clone(),
                                scheme: cu.scheme.clone(),
                                selector: String::new(),
                            };
                            let prop_v = PropClause {
                                clause: cl,
                                chain: new_chain,
                                via_host_from: String::new(),
                            };
                            if let Some(rp) = run_pkgs.get_mut(v_id) {
                                if rp.insert(cu.pkg.clone()) {
                                    changed = true;
                                }
                            }
                            if let Some(m) = eff_run.get_mut(v_id) {
                                if insert_prop(m, prop_v) {
                                    changed = true;
                                }
                            }
                        }
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    // Verify pinch-freedom in deterministic (wave_index, recipe_id, pkg) order
    for (w_idx, wave) in waves.iter().enumerate() {
        for v_id in wave {
            let Some(v_rec) = recipe_map.get(v_id) else {
                continue;
            };

            let mut host_by_pkg: BTreeMap<String, Vec<PropClause>> = BTreeMap::new();
            if let Some(hm) = eff_host.get(v_id) {
                for p in hm.values() {
                    host_by_pkg
                        .entry(p.clause.pkg.clone())
                        .or_default()
                        .push(p.clone());
                }
            }

            let mut run_by_pkg: BTreeMap<String, Vec<PropClause>> = BTreeMap::new();
            if let Some(rm) = eff_run.get(v_id) {
                for p in rm.values() {
                    run_by_pkg
                        .entry(p.clause.pkg.clone())
                        .or_default()
                        .push(p.clone());
                }
            }

            let mut rc_by_pkg: BTreeMap<String, Vec<PropClause>> = BTreeMap::new();
            if let Some(rcm) = eff_rc.get(v_id) {
                for p in rcm.values() {
                    rc_by_pkg
                        .entry(p.clause.pkg.clone())
                        .or_default()
                        .push(p.clone());
                }
            }

            // Check 1: HOST stratum self-pinch
            for (pkg, props) in &host_by_pkg {
                if let Some((mus_ids, chain)) = check_group_pinch(props) {
                    let mut witness = BTreeMap::new();
                    witness.insert("mus_size".to_string(), JsonVal::Int(mus_ids.len() as i64));
                    witness.insert("pinched_package".to_string(), JsonVal::Str(pkg.clone()));
                    witness.insert("pinched_recipe".to_string(), JsonVal::Str(v_id.clone()));
                    witness.insert(
                        "propagation_chain".to_string(),
                        JsonVal::Arr(chain.into_iter().map(JsonVal::Str).collect()),
                    );
                    witness.insert("stratum".to_string(), JsonVal::Str("HOST".to_string()));
                    witness.insert("wave_index".to_string(), JsonVal::Int(w_idx as i64));
                    return make_waves_resp(
                        "BLACK",
                        "BLACK_TRANSITIVE_RUN_EXPORTS_PINCH",
                        &input_sha256,
                        &waves,
                        recipe_count,
                        &mus_ids,
                        witness,
                    );
                }
            }

            // Check 2: RUN stratum pinch
            for (pkg, props) in &run_by_pkg {
                if let Some((mus_ids, chain)) = check_group_pinch(props) {
                    let mut witness = BTreeMap::new();
                    witness.insert("mus_size".to_string(), JsonVal::Int(mus_ids.len() as i64));
                    witness.insert("pinched_package".to_string(), JsonVal::Str(pkg.clone()));
                    witness.insert("pinched_recipe".to_string(), JsonVal::Str(v_id.clone()));
                    witness.insert(
                        "propagation_chain".to_string(),
                        JsonVal::Arr(chain.into_iter().map(JsonVal::Str).collect()),
                    );
                    witness.insert("stratum".to_string(), JsonVal::Str("RUN".to_string()));
                    witness.insert("wave_index".to_string(), JsonVal::Int(w_idx as i64));
                    return make_waves_resp(
                        "BLACK",
                        "BLACK_TRANSITIVE_RUN_EXPORTS_PINCH",
                        &input_sha256,
                        &waves,
                        recipe_count,
                        &mus_ids,
                        witness,
                    );
                }
            }

            // Check 3: RUN + RUN_CONSTRAINED pinch
            for (pkg, rc_props) in &rc_by_pkg {
                let mut combined = run_by_pkg.get(pkg).cloned().unwrap_or_default();
                combined.extend(rc_props.iter().cloned());
                if let Some((mus_ids, chain)) = check_group_pinch(&combined) {
                    let mut witness = BTreeMap::new();
                    witness.insert("mus_size".to_string(), JsonVal::Int(mus_ids.len() as i64));
                    witness.insert("pinched_package".to_string(), JsonVal::Str(pkg.clone()));
                    witness.insert("pinched_recipe".to_string(), JsonVal::Str(v_id.clone()));
                    witness.insert(
                        "propagation_chain".to_string(),
                        JsonVal::Arr(chain.into_iter().map(JsonVal::Str).collect()),
                    );
                    witness.insert(
                        "stratum".to_string(),
                        JsonVal::Str("RUN_CONSTRAINED".to_string()),
                    );
                    witness.insert("wave_index".to_string(), JsonVal::Int(w_idx as i64));
                    return make_waves_resp(
                        "BLACK",
                        "BLACK_TRANSITIVE_RUN_EXPORTS_PINCH",
                        &input_sha256,
                        &waves,
                        recipe_count,
                        &mus_ids,
                        witness,
                    );
                }
            }

            // Check 4: Cross-stratum HOST <-> RUN pinch (honoring ignore_run_exports*)
            for (pkg, host_props) in &host_by_pkg {
                let Some(run_props) = run_by_pkg.get(pkg) else {
                    continue;
                };
                if v_rec.ignore_run_exports.contains(pkg) {
                    continue;
                }
                let host_kept: Vec<PropClause> = host_props
                    .iter()
                    .filter(|p| {
                        if p.via_host_from.is_empty() {
                            return true;
                        }
                        if v_rec.ignore_run_exports_from.contains(&p.via_host_from) {
                            return false;
                        }
                        if let Some(src_rec) = recipe_map.get(&p.via_host_from) {
                            if v_rec.ignore_run_exports_from.contains(&src_rec.name)
                                || src_rec
                                    .outputs
                                    .iter()
                                    .any(|o| v_rec.ignore_run_exports_from.contains(o))
                            {
                                return false;
                            }
                        }
                        true
                    })
                    .cloned()
                    .collect();
                if host_kept.is_empty() {
                    continue;
                }
                let mut combined = host_kept;
                combined.extend(run_props.iter().cloned());
                if let Some((mus_ids, chain)) = check_group_pinch(&combined) {
                    let mut witness = BTreeMap::new();
                    witness.insert("mus_size".to_string(), JsonVal::Int(mus_ids.len() as i64));
                    witness.insert("pinched_package".to_string(), JsonVal::Str(pkg.clone()));
                    witness.insert("pinched_recipe".to_string(), JsonVal::Str(v_id.clone()));
                    witness.insert(
                        "propagation_chain".to_string(),
                        JsonVal::Arr(chain.into_iter().map(JsonVal::Str).collect()),
                    );
                    witness.insert("stratum".to_string(), JsonVal::Str("HOST_RUN".to_string()));
                    witness.insert("wave_index".to_string(), JsonVal::Int(w_idx as i64));
                    return make_waves_resp(
                        "BLACK",
                        "BLACK_TRANSITIVE_RUN_EXPORTS_PINCH",
                        &input_sha256,
                        &waves,
                        recipe_count,
                        &mus_ids,
                        witness,
                    );
                }
            }
        }
    }

    // Stage 6: Optional paired cp3XX (XX >= 13) -> cp3XXt freethread wave parity check
    if require_ft {
        let mut gil_present: BTreeMap<(String, String), String> = BTreeMap::new();
        let mut ft_present: BTreeSet<(String, String)> = BTreeSet::new();
        for rec in &parsed_list {
            if rec.noarch == "python" || rec.noarch == "generic" {
                continue;
            }
            let Some((minor, is_ft)) = parse_cp3_minor(&rec.abi_tag) else {
                continue;
            };
            for pkg in &rec.outputs {
                if is_ft {
                    ft_present.insert((pkg.clone(), format!("cp3{minor}t")));
                } else {
                    gil_present.insert((pkg.clone(), format!("cp3{minor}")), rec.id.clone());
                }
            }
        }

        let mut missing_pairs: Vec<JsonVal> = Vec::new();
        for ((pkg, gil_abi), gil_rec_id) in gil_present {
            let expected_ft = format!("{gil_abi}t");
            if !ft_present.contains(&(pkg.clone(), expected_ft.clone())) {
                let mut m = BTreeMap::new();
                m.insert(
                    "expected_freethread_abi".to_string(),
                    JsonVal::Str(expected_ft),
                );
                m.insert("gil_abi".to_string(), JsonVal::Str(gil_abi));
                m.insert("gil_recipe".to_string(), JsonVal::Str(gil_rec_id));
                m.insert("package".to_string(), JsonVal::Str(pkg));
                missing_pairs.push(JsonVal::Obj(m));
            }
        }
        if !missing_pairs.is_empty() {
            let mut witness = BTreeMap::new();
            witness.insert(
                "missing_count".to_string(),
                JsonVal::Int(missing_pairs.len() as i64),
            );
            witness.insert("missing_pairs".to_string(), JsonVal::Arr(missing_pairs));
            return make_waves_resp(
                "BLACK",
                "BLACK_MISSING_FREETHREAD_WAVE_PAIR",
                &input_sha256,
                &waves,
                recipe_count,
                &[],
                witness,
            );
        }
    }

    let mut witness = BTreeMap::new();
    witness.insert(
        "bootstrap_edges_skipped".to_string(),
        JsonVal::Int(skipped_bootstrap_pairs.len() as i64),
    );
    witness.insert("edge_count".to_string(), JsonVal::Int(edge_count as i64));
    witness.insert(
        "fixed_point_iterations".to_string(),
        JsonVal::Int(fixed_point_iters as i64),
    );
    witness.insert(
        "freethread_pairs_checked".to_string(),
        JsonVal::Bool(require_ft),
    );
    witness.insert("wave_count".to_string(), JsonVal::Int(waves.len() as i64));

    make_waves_resp(
        "WHITE",
        "WHITE_WAVES_PINCH_FREE",
        &input_sha256,
        &waves,
        recipe_count,
        &[],
        witness,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_clause(id: &str, stratum: &str, pkg: &str, op: &str, ver: &str) -> JsonVal {
        let mut m = BTreeMap::new();
        m.insert("id".to_string(), JsonVal::Str(id.to_string()));
        m.insert("stratum".to_string(), JsonVal::Str(stratum.to_string()));
        m.insert("pkg".to_string(), JsonVal::Str(pkg.to_string()));
        m.insert("op".to_string(), JsonVal::Str(op.to_string()));
        m.insert("ver".to_string(), JsonVal::Str(ver.to_string()));
        m.insert("scheme".to_string(), JsonVal::Str("conda".to_string()));
        JsonVal::Obj(m)
    }

    fn mk_re(pkg: &str, min_v: &str, max_v: &str, strength: &str) -> JsonVal {
        let mut m = BTreeMap::new();
        m.insert("pkg".to_string(), JsonVal::Str(pkg.to_string()));
        m.insert("min_ver".to_string(), JsonVal::Str(min_v.to_string()));
        m.insert("min_inc".to_string(), JsonVal::Bool(true));
        m.insert("max_ver".to_string(), JsonVal::Str(max_v.to_string()));
        m.insert("max_inc".to_string(), JsonVal::Bool(false));
        m.insert("scheme".to_string(), JsonVal::Str("conda".to_string()));
        m.insert("strength".to_string(), JsonVal::Str(strength.to_string()));
        m.insert("source_pkg".to_string(), JsonVal::Str(pkg.to_string()));
        JsonVal::Obj(m)
    }

    fn mk_recipe(
        id: &str,
        outputs: &[&str],
        constraints: Vec<JsonVal>,
        run_exports: Vec<JsonVal>,
        abi_tag: &str,
    ) -> JsonVal {
        let mut m = BTreeMap::new();
        m.insert("id".to_string(), JsonVal::Str(id.to_string()));
        m.insert("name".to_string(), JsonVal::Str(id.to_string()));
        m.insert("version".to_string(), JsonVal::Str("1.0.0".to_string()));
        m.insert(
            "outputs".to_string(),
            JsonVal::Arr(outputs.iter().map(|s| JsonVal::Str((*s).to_string())).collect()),
        );
        m.insert("noarch".to_string(), JsonVal::Str(String::new()));
        m.insert("abi_tag".to_string(), JsonVal::Str(abi_tag.to_string()));
        m.insert("constraints".to_string(), JsonVal::Arr(constraints));
        m.insert("run_exports".to_string(), JsonVal::Arr(run_exports));
        m.insert("ignore_run_exports".to_string(), JsonVal::Arr(Vec::new()));
        m.insert(
            "ignore_run_exports_from".to_string(),
            JsonVal::Arr(Vec::new()),
        );
        JsonVal::Obj(m)
    }

    fn get_str_field<'a>(val: &'a JsonVal, key: &str) -> &'a str {
        match val {
            JsonVal::Obj(m) => as_str(m, key),
            _ => "",
        }
    }

    #[test]
    fn transitive_run_exports_pinch_detected() {
        let liba = mk_recipe(
            "liba",
            &["liba"],
            vec![],
            vec![mk_re("liba", "2.0.0", "3.0.0", "weak")],
            "",
        );
        let libb = mk_recipe(
            "libb",
            &["libb"],
            vec![mk_clause("libb:h:liba", "HOST", "liba", ">=", "0")],
            vec![mk_re("libb", "1.0.0", "2.0.0", "weak")],
            "",
        );
        let app = mk_recipe(
            "app",
            &["app"],
            vec![
                mk_clause("app:h:libb", "HOST", "libb", ">=", "0"),
                mk_clause("app:r:liba", "RUN", "liba", "<", "2.0.0"),
            ],
            vec![],
            "",
        );
        let mut req = BTreeMap::new();
        req.insert("cmd".to_string(), JsonVal::Str("prove_waves".to_string()));
        req.insert("recipes".to_string(), JsonVal::Arr(vec![liba, libb, app]));
        let resp = handle_prove_waves(&req);
        assert_eq!(get_str_field(&resp, "verdict"), "BLACK");
        assert_eq!(
            get_str_field(&resp, "reason_code"),
            "BLACK_TRANSITIVE_RUN_EXPORTS_PINCH"
        );
    }

    #[test]
    fn lex_minimal_cycle_and_bootstrap_seed_break() {
        let a = mk_recipe(
            "a",
            &["a"],
            vec![mk_clause("a:h:b", "HOST", "b", ">=", "0")],
            vec![],
            "",
        );
        let b = mk_recipe(
            "b",
            &["b"],
            vec![mk_clause("b:h:a", "HOST", "a", ">=", "0")],
            vec![],
            "",
        );
        let mut req = BTreeMap::new();
        req.insert("cmd".to_string(), JsonVal::Str("prove_waves".to_string()));
        req.insert(
            "recipes".to_string(),
            JsonVal::Arr(vec![a.clone(), b.clone()]),
        );
        let cyc = handle_prove_waves(&req);
        assert_eq!(get_str_field(&cyc, "reason_code"), "BLACK_BUILDOUT_CYCLE");

        req.insert(
            "bootstrap_seeds".to_string(),
            JsonVal::Arr(vec![JsonVal::Str("a".to_string())]),
        );
        let ok = handle_prove_waves(&req);
        assert_eq!(get_str_field(&ok, "verdict"), "WHITE");
        assert_eq!(get_str_field(&ok, "reason_code"), "WHITE_WAVES_PINCH_FREE");
    }

    #[test]
    fn duplicate_producer_and_freethread_pairs() {
        let r1 = mk_recipe("r1", &["dup"], vec![], vec![], "");
        let r2 = mk_recipe("r2", &["dup"], vec![], vec![], "");
        let mut req = BTreeMap::new();
        req.insert("cmd".to_string(), JsonVal::Str("prove_waves".to_string()));
        req.insert("recipes".to_string(), JsonVal::Arr(vec![r1, r2]));
        let dup = handle_prove_waves(&req);
        assert_eq!(
            get_str_field(&dup, "reason_code"),
            "BLACK_DUPLICATE_OUTPUT_PRODUCER"
        );

        let np314 = mk_recipe("numpy-cp314", &["numpy"], vec![], vec![], "cp314");
        let mut ft_req = BTreeMap::new();
        ft_req.insert("cmd".to_string(), JsonVal::Str("prove_waves".to_string()));
        ft_req.insert("recipes".to_string(), JsonVal::Arr(vec![np314.clone()]));
        ft_req.insert(
            "require_freethread_pairs".to_string(),
            JsonVal::Bool(true),
        );
        let missing = handle_prove_waves(&ft_req);
        assert_eq!(
            get_str_field(&missing, "reason_code"),
            "BLACK_MISSING_FREETHREAD_WAVE_PAIR"
        );

        let np314t = mk_recipe("numpy-cp314t", &["numpy"], vec![], vec![], "cp314t");
        ft_req.insert(
            "recipes".to_string(),
            JsonVal::Arr(vec![np314, np314t]),
        );
        let paired = handle_prove_waves(&ft_req);
        assert_eq!(get_str_field(&paired, "verdict"), "WHITE");
    }
}

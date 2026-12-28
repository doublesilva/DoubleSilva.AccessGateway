#!/usr/bin/env python3
"""T09.10.1 — Guarda estática dos workflows do GitHub Actions (CI e Deploy independentes).

Falha (exit 1) se:
  * CI tiver permissão de escrita, secrets, ambiente, ou qualquer comando de deploy/acesso remoto;
  * Deploy tiver outro gatilho além de workflow_dispatch (nada de push, pull_request, workflow_run, schedule, workflow_call);
  * Deploy não tiver ambiente protegido, controle de concorrência, seleção explícita de commit e confirmação;
  * secrets forem referenciados fora do job de deploy (jobs de validação e build não têm secrets);
  * um workflow referenciar arquivo do repositório que não existe;
  * o worker puder ser habilitado pelo Deploy.
Requer PyYAML. Uso: python3 scripts/ci/check-workflows.py [raiz-do-repositório]
"""
import os
import re
import sys

import yaml

ROOT = sys.argv[1] if len(sys.argv) > 1 else "."
errors = []


def err(msg):
    errors.append(msg)


def load(name):
    path = os.path.join(ROOT, ".github", "workflows", name)
    if not os.path.isfile(path):
        err(f"{name}: arquivo ausente")
        return None, ""
    text = open(path, encoding="utf-8").read()
    doc = yaml.safe_load(text)
    return doc, text


def triggers(doc):
    on = doc.get("on", doc.get(True))  # PyYAML lê a chave "on" como booleano True
    return on if isinstance(on, dict) else {k: None for k in (on if isinstance(on, list) else [on])}


def all_run_text(doc):
    out = []
    for job in doc.get("jobs", {}).values():
        for step in job.get("steps", []) or []:
            if "run" in step:
                out.append(step["run"])
    return "\n".join(out)


def check_paths(name, text):
    pattern = r"(?<![\w./-])((?:scripts|tests|deploy|src|docs)/[A-Za-z0-9_./+-]*[A-Za-z0-9_]|Dockerfile[A-Za-z0-9._-]*|AccessGateway\.slnx)"
    refs = set()
    for m in re.finditer(pattern, text):
        nxt = text[m.end():m.end() + 1]
        if nxt in ("$", "*", "{") or (nxt == "." and text[m.end() + 1:m.end() + 2] in ("$", "*", "{")):
            continue  # caminho montado em tempo de execução (variável ou glob)
        refs.add(m.group(1))
    for ref in sorted(refs):
        if not os.path.exists(os.path.join(ROOT, ref)):
            err(f"{name}: caminho inexistente no repositório: {ref}")


ci, ci_text = load("ci.yml")
dp, dp_text = load("deploy.yml")

if ci:
    t = triggers(ci)
    for forbidden in ("workflow_run", "schedule", "workflow_call", "release", "deployment"):
        if forbidden in t:
            err(f"ci.yml: gatilho não permitido: {forbidden}")
    if "pull_request_target" in t:
        err("ci.yml: pull_request_target não é permitido (executaria código de forks com permissões)")
    perms = ci.get("permissions")
    if perms != {"contents": "read"}:
        err(f"ci.yml: permissions deve ser exatamente {{contents: read}} (atual: {perms})")
    for jn, job in ci.get("jobs", {}).items():
        if "environment" in job:
            err(f"ci.yml: job {jn} usa environment (a CI não acessa ambientes de implantação)")
        if "permissions" in job and any(v != "read" for v in (job["permissions"] or {}).values()):
            err(f"ci.yml: job {jn} eleva permissões")
    if re.search(r"\$\{\{\s*secrets\.", ci_text.replace("secrets.GITHUB_TOKEN", "")):
        err("ci.yml: não pode referenciar secrets")
    for bad in ("tailscale", "ssh ", "scp ", "deploy-accessgateway", "sudo -n", "workflow_run", "gh workflow run", "repository_dispatch"):
        if bad in all_run_text(ci) + ci_text.split("jobs:")[0] or (bad == "tailscale" and "tailscale/" in ci_text):
            err(f"ci.yml: contém '{bad}' (a CI nunca implanta nem acessa produção)")
    if "ci-success" not in ci.get("jobs", {}):
        err("ci.yml: falta o job agregador ci-success (gate do Deploy)")
    check_paths("ci.yml", ci_text)

if dp:
    t = triggers(dp)
    if set(t) != {"workflow_dispatch"}:
        err(f"deploy.yml: o único gatilho permitido é workflow_dispatch (atual: {sorted(map(str, t))})")
    inputs = (t.get("workflow_dispatch") or {}).get("inputs", {})
    for need in ("commit_sha", "mode", "target", "confirm"):
        if need not in inputs:
            err(f"deploy.yml: input obrigatório ausente: {need}")
    if inputs.get("commit_sha", {}).get("required") is not True:
        err("deploy.yml: commit_sha deve ser obrigatório (versão explícita)")
    if inputs.get("mode", {}).get("default") != "validate-only":
        err("deploy.yml: o modo padrão deve ser validate-only")
    if any("worker" in str(o).lower() for o in inputs.get("target", {}).get("options", [])):
        err("deploy.yml: o worker não pode ser alvo de deploy")
    deploy_run = "\n".join(st.get("run", "") for st in (dp.get("jobs", {}).get("deploy", {}).get("steps") or []))
    if "worker" in re.sub(r"#.*", "", deploy_run).lower().replace("worker permanece desabilitado", ""):
        err("deploy.yml: o job de produção não pode mencionar o worker (ele nunca é habilitado)")
    jobs = dp.get("jobs", {})
    deploy_jobs = [n for n, j in jobs.items() if "environment" in j]
    if len(deploy_jobs) != 1:
        err("deploy.yml: exatamente um job deve declarar environment (o de produção)")
    for jn, job in jobs.items():
        text = yaml.safe_dump(job)
        uses_secrets = "secrets." in text
        if uses_secrets and jn not in deploy_jobs:
            err(f"deploy.yml: job {jn} referencia secrets fora do job com ambiente protegido")
        if jn in deploy_jobs:
            cond = str(job.get("if", ""))
            if "inputs.mode == 'deploy'" not in cond or "inputs.mode == 'preflight'" not in cond or "validate-only" in cond:
                err("deploy.yml: o job de produção deve rodar só em mode == 'deploy' ou 'preflight' (nunca em validate-only)")
            for st in job.get("steps", []) or []:
                if "--apply" in str(st.get("run", "")) and str(st.get("if", "")).replace(" ", "") != "inputs.mode=='deploy'":
                    err("deploy.yml: o passo que executa --apply deve ter if: inputs.mode == 'deploy' (preflight nunca aplica)")
            if "needs" not in job:
                err("deploy.yml: o job de produção deve depender de validação e build")
    if "concurrency" not in dp or "accessgateway-production" not in str(dp.get("concurrency")):
        err("deploy.yml: concurrency de produção ausente")
    if (dp.get("concurrency") or {}).get("cancel-in-progress") is not False:
        err("deploy.yml: cancel-in-progress deve ser false (nunca interromper um deploy em curso)")
    if "permissions" not in dp:
        err("deploy.yml: permissions explícitas ausentes")
    if "ci-success" not in dp_text:
        err("deploy.yml: deve verificar o check ci-success do commit selecionado")
    check_paths("deploy.yml", dp_text)

if errors:
    print("FALHA na guarda dos workflows:")
    for e in errors:
        print(f"  - {e}")
    sys.exit(1)
print("OK: CI e Deploy são independentes e atendem às regras de proteção")

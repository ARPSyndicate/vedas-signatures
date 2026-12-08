#!/usr/bin/env python3
"""lint_slop: detect AI-slop signatures (generic probes, generic-only rules, response-only rules, ...).
Usage: lint_slop.py [--all-flags] [CVE-ID ...]   (no IDs = whole corpus)
Exit 1 if any BLOCKING flag is found. Non-blocking flags are printed as warnings."""
import os,re,sys,csv,glob,collections,yaml
REPO=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BLOCKING={"N1_generic_probe","N4_generic_sql_error_only","S2_generic_only","S5_cookie_negation","N0_yaml_parse","N6_login_no_cookie_reuse"}
GENERIC_PATH=re.compile(r'^(\{\{BaseURL\}\})?/?(index\.php)?\?(q|id|s|search|p|page_id|name|x|query|keyword|key|title)=',re.I)
GENERIC_ERR=("sql syntax","mysql_fetch","you have an error in your sql","warning: mysql","mysqli","pg_query","unclosed quotation","ora-0","sqlstate","sql error","odbc","syntax error")
STATE_PATH=re.compile(r'(upload|create|add_?user|adduser|delete|remove|save|update|import|register|install|activate|reset|set_?config|setconfig|restore|edit_?profile|change_?password)',re.I)
READ_MARK=re.compile(r'(interactsh|randstr|md5\(|sleep|duration|root:|\{\{)',re.I)
def reqs(t):
    h=t.get('http') or t.get('requests') or []
    return h if isinstance(h,list) else []
def flat_paths(r):
    out=[]
    for p in (r.get('path') or []): out.append(str(p))
    for raw in (r.get('raw') or []):
        m=re.search(r'^\s*(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\s+(\S+)',str(raw),re.M)
        if m: out.append(m.group(2))
    return out
def scan_nuclei(f,flags):
    cve=os.path.basename(f)[:-5]
    s=open(f,errors='ignore').read()
    try: t=yaml.safe_load(s)
    except Exception as e: flags.append((cve,'nuclei','N0_yaml_parse',str(e)[:60])); return
    if not isinstance(t,dict): return
    rs=reqs(t)
    if not rs: return
    paths=[];methods=set();allwords=[];types=[];dsl=[]
    for r in rs:
        paths+=flat_paths(r)
        methods.add(str(r.get('method','')).upper())
        for raw in (r.get('raw') or []):
            m=re.search(r'^\s*(GET|POST|PUT|DELETE|PATCH)\s',str(raw),re.M)
            if m: methods.add(m.group(1))
        for m in (r.get('matchers') or []):
            types.append(m.get('type'))
            allwords+= [str(w).lower() for w in (m.get('words') or [])]
            dsl+= [str(w) for w in (m.get('dsl') or [])]
    tags=str((t.get('info') or {}).get('tags',''))
    body=s.lower()
    # N1 generic probe
    gp=[p for p in paths if GENERIC_PATH.search(p.replace('{{BaseURL}}',''))]
    if paths and len(gp)==len([p for p in paths]) and not re.search(r'(root:|interactsh|sleep\(|duration|md5\(|%25[0-9a-f]{2})',body):
        flags.append((cve,'nuclei','N1_generic_probe',gp[0][:80]))
    # N4 generic sql-error-only matchers
    if allwords and all(any(g in w for g in GENERIC_ERR) for w in allwords) and not re.search(r'sleep|duration|interactsh',body):
        flags.append((cve,'nuclei','N4_generic_sql_error_only',';'.join(allwords[:3])[:80]))
    # N3 status-only
    if types and all(x=='status' for x in types):
        flags.append((cve,'nuclei','N3_status_only',''))
    # N2 version-only
    if re.search(r'(readme\.txt|style\.css|/changelog)',' '.join(paths),re.I) and not re.search(r'(randstr|interactsh|sleep|duration|root:)',body) and any(('stable tag' in w or 'version' in w) for w in allwords):
        flags.append((cve,'nuclei','N2_version_only',' '.join(paths)[:80]))
    # N5 state-changing
    if (methods & {'POST','PUT','DELETE','PATCH'}) and any(STATE_PATH.search(p) for p in paths) and 'wp-login' not in ' '.join(paths) :
        flags.append((cve,'nuclei','N5_state_change_review',[p for p in paths if STATE_PATH.search(p)][0][:80]))
    if re.search(r'filename="[^"]*\.(php|phtml|jsp|aspx|phar)"',s,re.I) or 'multipart/form-data' in body and re.search(r'\.php',body) and 'upload' in body:
        flags.append((cve,'nuclei','N5_file_upload',''))
    # N6 authenticated without login / login without cookie-reuse
    login=bool(re.search(r'wp-login|/login|j_security|signin',' '.join(paths).lower()+body))
    if 'authenticated' in tags and not login:
        flags.append((cve,'nuclei','N6_auth_tag_no_login',''))
    if re.search(r'POST\s+/wp-login\.php',s) and 'cookie-reuse' not in s:
        flags.append((cve,'nuclei','N6_login_no_cookie_reuse',''))
    # N7 fixed marker
    if re.search(r'alert\(1\)|alert\(document\.domain\)|confirm\(1\)',s) and 'randstr' not in s:
        flags.append((cve,'nuclei','N7_fixed_xss_marker',''))
    # N9 weak single matcher
    ms=[m for r in rs for m in (r.get('matchers') or [])]
    if len(ms)==1 and ms[0].get('type')=='word' and len(ms[0].get('words') or [])==1 and len(str(ms[0]['words'][0]))<8:
        flags.append((cve,'nuclei','N9_single_short_word',str(ms[0]['words'][0])))
    # N10 oast without interactsh
    if 'oast' in tags and 'interactsh' not in body:
        flags.append((cve,'nuclei','N10_oast_no_interactsh',''))
def scan_suricata(f,flags):
    cve=os.path.basename(f)[:-6]
    for l in open(f,errors='ignore'):
        if not l.startswith('alert'): continue
        body=l[l.find('('):]
        conts=re.findall(r'content:"([^"]*)"',body)
        conts=[c for c in conts if c.lower() not in ('get','post','put','delete','http/1.1','options')]
        pcre=re.findall(r'pcre:"([^"]*)"',body)
        resp=bool(re.search(r'file\.data|http\.stat_code|http\.response',body))
        req=bool(re.search(r'http\.(uri|method|request_body|header|cookie|user_agent)|urilen',body))
        if resp and not req: flags.append((cve,'suricata','S3_response_only','')); continue
        if not pcre and len(conts)<=1: flags.append((cve,'suricata','S1_single_content',(conts[:1] or [''])[0][:60]))
        generic={'index.php','passwd','/etc/passwd','admin-ajax.php','wp-login.php','=http://','.php','select','union','<script'}
        if conts and all(c.lower() in generic for c in conts) and not pcre:
            flags.append((cve,'suricata','S2_generic_only',';'.join(conts)[:60]))
        if re.search(r'http\.cookie;\s*content:!',body): flags.append((cve,'suricata','S5_cookie_negation',''))
def main():
    ids=set(a for a in sys.argv[1:] if a.startswith("CVE-"))
    show_all="--all-flags" in sys.argv
    flags=[]
    for f in sorted(glob.glob(f"{REPO}/nuclei/*/*.yaml")):
        if ids and os.path.basename(f)[:-5] not in ids: continue
        scan_nuclei(f,flags)
    for f in sorted(glob.glob(f"{REPO}/suricata/*/*.rules")):
        if ids and os.path.basename(f)[:-6] not in ids: continue
        scan_suricata(f,flags)
    bad=[x for x in flags if x[2] in BLOCKING]
    for x in bad: print("ERROR",x[0],x[1],x[2],x[3])
    warn=collections.Counter(x[2] for x in flags if x[2] not in BLOCKING)
    for k,v in sorted(warn.items()): print(f"warning-class {k}: {v}")
    if show_all:
        for x in flags:
            if x[2] not in BLOCKING: print("WARN",*x)
    print(f"slop lint: {len(bad)} blocking, {sum(warn.values())} warnings")
    sys.exit(1 if bad else 0)
main()

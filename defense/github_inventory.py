"""Bounded, read-only GitHub.com App installation inventory.

The operator supplies a short-lived App JWT; the collector mints only a
metadata-read installation credential, never reads source contents or mutates
repositories. All repository requests are fixed to the GitHub Cloud API.
"""
import json,re,ssl
from urllib.request import Request,build_opener,HTTPRedirectHandler,HTTPSHandler,ProxyHandler
from urllib.error import HTTPError,URLError
from urllib.parse import urlsplit,parse_qs
from defense.discovery import require,validate
from defense.engine import ContractError,timestamp,_unique_object,_reject_nonfinite
from defense.collection_runtime import utc_now

API="https://api.github.com"
API_VERSION="2026-03-10"
PAGE_SIZE=100
MAX_RESPONSE=16*1024*1024
TOKEN=re.compile(r"[A-Za-z0-9_.-]{1,8192}")
LINK=re.compile(r'\s*<([^<>]+)>\s*;\s*rel="(next|prev|first|last)"\s*')
def _id(v):
    require(type(v) is int and 0<v<10**20,"invalid_github_id")
    return str(v)

class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None

def _transport(method,path,token,body=None):
    require(TOKEN.fullmatch(token) is not None,"invalid_github_credential")
    require((method=="GET" and (re.fullmatch(r"/app/installations/[1-9][0-9]{0,19}",path) or re.fullmatch(r"/app/hook/deliveries\?per_page=100(?:&cursor=[A-Za-z0-9_.~%+-]{1,2048})?",path) or re.fullmatch(r"/installation/repositories\?per_page=100&page=[1-9][0-9]{0,5}",path)))
            or (method=="POST" and re.fullmatch(r"/app/installations/[1-9][0-9]{0,19}/access_tokens",path) and body=={"permissions":{"metadata":"read"}}),"github_http_scope")
    headers={"Accept":"application/vnd.github+json","Authorization":"Bearer "+token,"X-GitHub-Api-Version":API_VERSION,"User-Agent":"Wardlattice-inventory"}
    data=None
    if body is not None:headers["Content-Type"]="application/json";data=json.dumps(body).encode("utf-8")
    request=Request(API+path,data=data,headers=headers,method=method)
    # Fixed HTTPS host, verified TLS, no redirects or ambient proxy routing.
    opener=build_opener(ProxyHandler({}),_NoRedirect(),HTTPSHandler(context=ssl.create_default_context()))
    try:
        with opener.open(request,timeout=20) as r:
            require(r.status==(201 if method=="POST" else 200),"github_unexpected_http_status")
            payload=r.read(MAX_RESPONSE+1);require(len(payload)<=MAX_RESPONSE,"github_response_limit")
            parsed=json.loads(payload.decode("utf-8"),object_pairs_hook=_unique_object,parse_constant=_reject_nonfinite)
            links=r.headers.get_all("Link") or []
            return parsed,",".join(links) if links else None
    except HTTPError as e:
        e.close()
        raise ContractError("github_rate_or_access_limited" if e.code in (403,429) else "github_http_denied") from None
    except (URLError,TimeoutError,OSError,UnicodeError,ValueError,RecursionError):
        raise ContractError("github_transport_or_response_error") from None

def _next(link,page):
    if link is None:return None
    require(isinstance(link,str) and 0<len(link)<=8192,"github_invalid_pagination")
    relations={}
    for part in link.split(","):
        m=LINK.fullmatch(part);require(m is not None,"github_invalid_pagination")
        url,relation=m.groups();require(relation not in relations,"github_duplicate_pagination_relation")
        try:u=urlsplit(url);params=parse_qs(u.query,keep_blank_values=True,strict_parsing=True)
        except ValueError:raise ContractError("github_invalid_pagination") from None
        require(u.scheme=="https" and u.netloc=="api.github.com" and u.path=="/installation/repositories" and not u.fragment,"github_pagination_scope")
        require(set(params)=={"page","per_page"} and params["per_page"]==["100"] and len(params["page"])==1
                and re.fullmatch(r"[1-9][0-9]{0,5}",params["page"][0]) is not None,"github_invalid_pagination")
        relations[relation]=int(params["page"][0])
    nxt=relations.get("next")
    require(nxt is None or nxt==page+1,"github_nonsequential_pagination")
    return nxt

class GitHubCloudClient:
    def __init__(self,app_jwt,transport=_transport,clock=utc_now):
        require(isinstance(app_jwt,str) and TOKEN.fullmatch(app_jwt) and len(app_jwt.split("."))==3 and all(app_jwt.split(".")),"invalid_github_app_jwt")
        self._jwt=app_jwt;self._transport=transport;self._clock=clock
    def session(self,scope):return _Installation(self,scope)

    def delivery_page(self, cursor=None):
        from urllib.parse import quote
        path = "/app/hook/deliveries?per_page=100"
        if cursor is not None:
            require(isinstance(cursor, str) and 0 < len(cursor) <= 512, "invalid_delivery_cursor")
            path += "&cursor=" + quote(cursor, safe="")
        return self._transport("GET", path, self._jwt)

class _Installation:
    def __init__(self,client,scope):
        self.client=client;self.scope=scope;self._token=None;self._expiry=None;self._verified=False;self._count=0
        self._path="/app/installations/"+scope["installation_id"]
    def verify(self):
        r,_=self.client._transport("GET",self._path,self.client._jwt)
        require(isinstance(r,dict) and isinstance(r.get("account"),dict),"github_invalid_installation")
        a=r["account"]
        require(_id(r.get("id"))==self.scope["installation_id"] and _id(r.get("app_id"))==self.scope["app_id"]
                and _id(a.get("id"))==self.scope["owner_id"] and a.get("type")=="Organization"
                and r.get("target_type")=="Organization" and r.get("repository_selection")==self.scope["repository_selection"]
                and "suspended_at" in r and r["suspended_at"] is None,"provider_scope_mismatch")
        self._verified=True
    def _credential(self):
        require(self._verified,"github_installation_not_verified")
        if self._token is None:
            r,_=self.client._transport("POST",self._path+"/access_tokens",self.client._jwt,{"permissions":{"metadata":"read"}})
            require(isinstance(r,dict) and r.get("permissions")=={"metadata":"read"} and isinstance(r.get("token"),str)
                    and TOKEN.fullmatch(r["token"]) is not None,"github_token_scope_mismatch")
            expiry=r.get("expires_at");require(isinstance(expiry,str),"github_token_expiry_missing")
            t=timestamp(self.client._clock());end=timestamp(expiry)
            require(0<(end-t).total_seconds()<=3600,"github_token_expiry_invalid")
            self._token=r["token"];self._expiry=end
        require(timestamp(self.client._clock())<self._expiry,"github_token_expired")
        return self._token
    def page(self,current,version):
        page=1 if current is None else int(current)
        # The only cursor accepted is generated by our fixed-host Link parser.
        require(1<=page<=512,"github_page_limit")
        r,link=self.client._transport("GET",f"/installation/repositories?per_page={PAGE_SIZE}&page={page}",self._credential())
        require(isinstance(r,dict) and type(r.get("total_count")) is int and 0<=r["total_count"]<10**12
                and isinstance(r.get("repositories"),list) and len(r["repositories"])<=PAGE_SIZE,"github_invalid_repository_page")
        count=r["total_count"];require(version is None or count==version,"github_inventory_count_changed")
        nxt=_next(link,page);rows=[]
        for repo in r["repositories"]:
            require(isinstance(repo,dict) and isinstance(repo.get("owner"),dict),"github_invalid_repository")
            owner=repo["owner"];owner_id=_id(owner.get("id"))
            require(owner_id==self.scope["owner_id"] and owner.get("type")=="Organization","provider_scope_mismatch")
            require(isinstance(owner.get("login"),str) and isinstance(repo.get("name"),str) and isinstance(repo.get("full_name"),str)
                    and repo["full_name"].casefold()==(owner["login"]+"/"+repo["name"]).casefold(),"github_repository_name_mismatch")
            branch=repo.get("default_branch");require(branch is None or isinstance(branch,str),"github_invalid_default_branch")
            row={"provider":"github","repository_id":_id(repo.get("id")),"owner_id":owner_id,"full_name":repo["full_name"],
                 "default_branch":branch or None,"visibility":repo.get("visibility"),
                 "archived":repo.get("archived"),"disabled":repo.get("disabled")}
            validate("repository_metadata",row);rows.append(row)
        received=self._count+len(rows)
        require(received<=count and ((nxt is None and received==count) or (nxt is not None and rows and received<count)),"github_incomplete_pagination")
        self._count=received
        return rows,str(nxt) if nxt is not None else None,count

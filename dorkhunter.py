#!/usr/bin/env python3
"""
DorkHunter - one target in, Google + GitHub + Shodan dorks out.

Type a target domain (e.g. target.com). Every dork template is filled
with that target automatically, and you get:
  1. A clickable HTML report (every dork = one click to live results)
  2. A Markdown report + dorks.json
  3. Real API results, if keys are set:
       SHODAN_API_KEY  -> Shodan host search results (uses query credits)
       GITHUB_TOKEN    -> GitHub code search results (URLs only)

Stdlib only. Python 3.10+. No pip install needed.

AUTHORIZED USE ONLY: run this only on targets you own or are
authorized to test (bug bounty scope / written permission).
If you find exposed secrets: do not use them. Report to the owner.
"""

import argparse
import html
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from datetime import datetime
from pathlib import Path

VERSION = "5.0.0"

# --------------------------------------------------------------------------
# Dork templates. {target} = full host typed, {root} = root domain,
# {company} = first label of root (e.g. target from target.com)
# --------------------------------------------------------------------------

GOOGLE_DORKS = [
    # category, name, query
    ("Subdomains & hosts", "All indexed pages", "site:{root}"),
    ("Subdomains & hosts", "Subdomains (exclude www)", "site:*.{root} -www"),
    ("Subdomains & hosts", "Dev / staging / test hosts", "site:{root} (inurl:dev OR inurl:staging OR inurl:test OR inurl:uat OR inurl:qa)"),
    ("Subdomains & hosts", "API hosts & paths", "site:{root} (inurl:api OR intitle:\"api documentation\" OR inurl:swagger OR inurl:openapi)"),
    ("Login & admin", "Login pages", "site:{root} (inurl:login OR inurl:signin OR intitle:login)"),
    ("Login & admin", "Admin panels", "site:{root} (inurl:admin OR inurl:dashboard OR intitle:\"admin panel\")"),
    ("Login & admin", "SSO / auth endpoints", "site:{root} (inurl:sso OR inurl:oauth OR inurl:saml OR inurl:auth)"),
    ("Exposed files", "Config & env files", "site:{root} (filetype:env OR filetype:ini OR filetype:conf OR filetype:cfg OR filetype:properties)"),
    ("Exposed files", "Backup & archive files", "site:{root} (filetype:bak OR filetype:backup OR filetype:zip OR filetype:tar OR filetype:gz OR filetype:sql)"),
    ("Exposed files", "Documents (pdf/xlsx/docx)", "site:{root} (filetype:pdf OR filetype:xlsx OR filetype:docx OR filetype:csv)"),
    ("Exposed files", "Directory listing", "site:{root} intitle:\"index of\""),
    ("Exposed files", "Log files", "site:{root} (filetype:log OR inurl:logs)"),
    ("Exposed files", "Git / source exposure", "site:{root} (inurl:.git OR inurl:.svn OR inurl:.env)"),
    ("Errors & leaks", "Error messages", "site:{root} (\"fatal error\" OR \"stack trace\" OR \"syntax error\" OR \"exception in thread\")"),
    ("Errors & leaks", "SQL errors", "site:{root} (\"sql syntax\" OR \"mysql_fetch\" OR \"ORA-\" OR \"PostgreSQL\" \"error\")"),
    ("Errors & leaks", "Internal / confidential docs", "site:{root} (\"internal use only\" OR \"confidential\" OR \"do not distribute\")"),
    ("Parameters & endpoints", "URLs with parameters", "site:{root} inurl:? inurl:="),
    ("Parameters & endpoints", "ID parameters (IDOR hunting)", "site:{root} (inurl:id= OR inurl:user_id= OR inurl:account_id= OR inurl:order_id=)"),
    ("Parameters & endpoints", "Redirect parameters", "site:{root} (inurl:redirect= OR inurl:return_url= OR inurl:next= OR inurl:url=)"),
    ("Parameters & endpoints", "Upload endpoints", "site:{root} (inurl:upload OR intitle:\"upload file\")"),
    ("Cloud & storage", "S3 buckets mentioning target", "\"{root}\" site:s3.amazonaws.com"),
    ("Cloud & storage", "Azure / GCP storage", "\"{root}\" (site:blob.core.windows.net OR site:storage.googleapis.com)"),
    ("Cloud & storage", "Firebase", "\"{company}\" site:firebaseio.com"),
    ("Mentions off-site", "Pastebin mentions", "\"{root}\" site:pastebin.com"),
    ("Mentions off-site", "Trello / Notion / Docs mentions", "\"{root}\" (site:trello.com OR site:notion.site OR site:docs.google.com)"),
    ("Mentions off-site", "Code hosts mentioning target", "\"{root}\" (site:gitlab.com OR site:bitbucket.org OR site:codepen.io)"),
    ("People & email", "Email addresses", "\"@{root}\" email"),
    ("People & email", "Employee profiles", "site:linkedin.com \"{company}\" (security OR engineer OR developer)"),
    ("Security pages", "Security / disclosure page", "site:{root} (inurl:security OR inurl:responsible-disclosure OR inurl:bug-bounty)"),
    ("Security pages", "security.txt", "site:{root} inurl:security.txt"),
]

GITHUB_DORKS = [
    ("Mentions", "Any code mentioning target", "\"{root}\""),
    ("Mentions", "Target in config files", "\"{root}\" filename:config"),
    ("Mentions", "Target in env files", "\"{root}\" filename:.env"),
    ("Mentions", "Target in JSON", "\"{root}\" extension:json"),
    ("Mentions", "Target in YAML", "\"{root}\" extension:yaml"),
    ("Sensitive (report, never use)", "Password near target", "\"{root}\" password"),
    ("Sensitive (report, never use)", "API key near target", "\"{root}\" api_key"),
    ("Sensitive (report, never use)", "Secret near target", "\"{root}\" secret"),
    ("Sensitive (report, never use)", "Token near target", "\"{root}\" token"),
    ("Sensitive (report, never use)", "AWS keys near target", "\"{root}\" aws_access_key_id"),
    ("Sensitive (report, never use)", "Private key near target", "\"{root}\" \"BEGIN RSA PRIVATE KEY\""),
    ("Sensitive (report, never use)", "DB connection near target", "\"{root}\" (jdbc OR mongodb:// OR postgres:// OR mysql://)"),
    ("Company code", "Company name in code", "\"{company}\" extension:py"),
    ("Company code", "Company internal hostnames", "\"internal.{root}\" OR \"vpn.{root}\" OR \"jira.{root}\""),
    ("Company code", "Staging/dev hostnames", "\"staging.{root}\" OR \"dev.{root}\" OR \"test.{root}\""),
    ("Company code", "API endpoints of target", "\"api.{root}\""),
    ("Files", "Docker / CI files mentioning target", "\"{root}\" (filename:Dockerfile OR filename:docker-compose.yml OR path:.github/workflows)"),
    ("Files", "SQL dumps mentioning target", "\"{root}\" extension:sql"),
    ("Files", "Backup files mentioning target", "\"{root}\" (extension:bak OR extension:backup OR extension:old)"),
]

SHODAN_DORKS = [
    ("Hosts", "Hosts for target", "hostname:{root}"),
    ("Hosts", "Exact host", "hostname:{target}"),
    ("Hosts", "SSL cert for target", "ssl.cert.subject.cn:{root}"),
    ("Hosts", "SSL text mentions target", "ssl:\"{root}\""),
    ("Hosts", "HTTP title / page mentions", "http.html:\"{root}\""),
    ("Hosts", "Organization", "org:\"{company}\""),
    ("Exposure", "Hosts with known vulns", "hostname:{root} has_vuln:true"),
    ("Exposure", "Non-standard web ports", "hostname:{root} port:8080,8443,8000,8888,3000,5000"),
    ("Exposure", "Admin / login titles", "hostname:{root} http.title:\"login\""),
    ("Exposure", "Dashboard titles", "hostname:{root} http.title:\"dashboard\""),
    ("Services", "Databases exposed", "hostname:{root} port:3306,5432,27017,6379,9200"),
    ("Services", "Remote access exposed", "hostname:{root} port:22,3389,5900,23"),
    ("Services", "FTP / SMB exposed", "hostname:{root} port:21,445,139"),
    ("Services", "Mail servers", "hostname:{root} port:25,587,993,110"),
    ("Services", "Jenkins / CI", "hostname:{root} product:\"Jenkins\""),
    ("Services", "Elasticsearch", "hostname:{root} product:\"Elasticsearch\""),
    ("Services", "WordPress", "hostname:{root} http.html:\"wp-content\""),
    ("Services", "Default / welcome pages", "hostname:{root} http.title:\"Welcome\""),
]

# --------------------------------------------------------------------------
# Extended dorks (v2) - patterns collected from Medium bug-bounty dork
# guides, X/Twitter recon threads and public dork collections, rewritten
# target-scoped. Discovery only: a hit is a lead to verify manually
# inside authorized scope, never proof of a vulnerability.
# --------------------------------------------------------------------------

GOOGLE_DORKS_EXTENDED = [
    # Sensitive data & files
    ("Sensitive data", "Passwords in indexed text", "site:{root} (intext:password OR intext:passwd OR intext:credentials)"),
    ("Sensitive data", "API keys in indexed text", "site:{root} (intext:\"api_key\" OR intext:\"api key\" OR intext:\"access_token\")"),
    ("Sensitive data", "AWS keys mentioned", "\"{root}\" (intext:\"AKIA\" OR intext:\"aws_secret_access_key\")"),
    ("Sensitive data", "Private keys mentioned", "\"{root}\" intext:\"BEGIN RSA PRIVATE KEY\""),
    ("Sensitive data", "htpasswd / wp-config", "site:{root} (inurl:.htpasswd OR inurl:wp-config.php OR inurl:config.php)"),
    ("Sensitive data", "phpinfo pages", "site:{root} (inurl:phpinfo.php OR intitle:\"phpinfo()\")"),
    ("Sensitive data", "Debug / trace pages", "site:{root} (inurl:debug OR intitle:\"debug\" OR intext:\"DEBUG = True\")"),
    ("Sensitive data", "Spring Boot actuator", "site:{root} (inurl:actuator OR inurl:/env OR inurl:/heapdump)"),
    ("Sensitive data", "Source maps & JS bundles", "site:{root} (filetype:map OR inurl:.js.map)"),
    ("Sensitive data", "JS files (endpoints in code)", "site:{root} filetype:js"),
    ("Sensitive data", "DS_Store / git / svn leftovers", "site:{root} (inurl:.DS_Store OR inurl:.git/config OR inurl:.svn/entries)"),
    ("Sensitive data", "robots.txt / sitemap (hidden paths)", "site:{root} (inurl:robots.txt OR inurl:sitemap.xml)"),
    ("Sensitive data", "Database file extensions", "site:{root} (ext:sql OR ext:db OR ext:dbf OR ext:mdb OR ext:sqlite)"),
    ("Sensitive data", "Backup extensions", "site:{root} (ext:bkf OR ext:bkp OR ext:bak OR ext:old OR ext:backup OR ext:orig OR ext:save)"),
    ("Sensitive data", "Config extensions", "site:{root} (ext:conf OR ext:cnf OR ext:config OR ext:ini OR ext:yaml OR ext:yml OR ext:toml)"),
    ("Sensitive data", "Source code extensions", "site:{root} (ext:php OR ext:jsp OR ext:asp OR ext:aspx OR ext:java OR ext:py) inurl:\"?\""),
    ("Sensitive data", "Office docs confidential", "site:{root} (ext:doc OR ext:docx OR ext:pdf OR ext:xls OR ext:xlsx OR ext:ppt OR ext:pptx) (intext:confidential OR intext:\"internal use only\")"),
    ("Sensitive data", "Spreadsheets (creds hide here)", "site:{root} (ext:xls OR ext:xlsx OR ext:csv) (intext:password OR intext:username OR intext:email)"),
    ("Sensitive data", "Session IDs in URLs", "site:{root} (inurl:sessionid OR inurl:JSESSIONID OR inurl:PHPSESSID OR inurl:session_id)"),
    ("Sensitive data", "Juicy inurl keywords", "site:{root} (inurl:conf OR inurl:env OR inurl:cgi OR inurl:bin OR inurl:etc OR inurl:root OR inurl:sql OR inurl:backup OR inurl:admin)"),
    # SQL injection prone surface (discovery only)
    ("SQLi prone", "SQLi params set 1", "site:{root} (inurl:id= OR inurl:pid= OR inurl:category= OR inurl:cat= OR inurl:sid= OR inurl:dir=)"),
    ("SQLi prone", "SQLi params set 2", "site:{root} (inurl:query= OR inurl:name= OR inurl:from= OR inurl:filter= OR inurl:sort= OR inurl:order=)"),
    ("SQLi prone", "PHP pages with id", "site:{root} ext:php inurl:id="),
    ("SQLi prone", "Classic php id pages", "site:{root} (inurl:\"news.php?id=\" OR inurl:\"article.php?id=\" OR inurl:\"product.php?id=\" OR inurl:\"page.php?id=\" OR inurl:\"item.php?id=\")"),
    ("SQLi prone", "MySQL errors indexed", "site:{root} (intext:\"mysql_fetch_assoc\" OR intext:\"Warning: mysql\" OR intext:\"SQLSTATE\")"),
    ("SQLi prone", "Other DB errors indexed", "site:{root} (intext:\"pg_query\" OR intext:\"ORA-01756\" OR intext:\"Microsoft OLE DB\" OR intext:\"sqlite3.OperationalError\")"),
    # XSS / SSRF / LFI / RCE prone params (discovery only)
    ("XSS prone", "XSS params", "site:{root} (inurl:q= OR inurl:s= OR inurl:search= OR inurl:query= OR inurl:keyword= OR inurl:lang= OR inurl:callback=)"),
    ("XSS prone", "Search forms", "site:{root} (inurl:search OR intitle:search) inurl:\"?\""),
    ("XSS prone", "Feedback/contact forms (blind XSS surface)", "site:{root} (inurl:feedback OR inurl:contact OR inurl:support) (inurl:form OR intitle:form)"),
    ("SSRF prone", "SSRF params", "site:{root} (inurl:url= OR inurl:path= OR inurl:dest= OR inurl:html= OR inurl:data= OR inurl:domain= OR inurl:host= OR inurl:load=)"),
    ("LFI prone", "LFI params", "site:{root} (inurl:file= OR inurl:page= OR inurl:include= OR inurl:template= OR inurl:view= OR inurl:doc=)"),
    ("RCE prone", "RCE-ish params", "site:{root} (inurl:cmd= OR inurl:exec= OR inurl:command= OR inurl:ping= OR inurl:query=)"),
    ("Redirect prone", "Open redirect params full set", "site:{root} (inurl:redir= OR inurl:redirect_uri= OR inurl:redirect_url= OR inurl:return_url= OR inurl:forward= OR inurl:dest= OR inurl:destination= OR inurl:relaystate= OR inurl:goto=)"),
    ("IDOR prone", "Object ID params full set", "site:{root} (inurl:uid= OR inurl:customer_id= OR inurl:invoice_id= OR inurl:ticket_id= OR inurl:profile_id= OR inurl:doc_id=)"),
    ("Upload", "Upload handlers", "site:{root} (inurl:upload.php OR inurl:upload.aspx OR inurl:upload.do OR inurl:fileupload OR inurl:uploader)"),
    # Admin access surface
    ("Admin access", "wp-admin / administrator", "site:{root} (inurl:wp-admin OR inurl:administrator OR inurl:webadmin OR inurl:moderator OR inurl:manage)"),
    ("Admin access", "cPanel / Plesk / Webmin", "site:{root} (inurl:cpanel OR inurl:plesk OR inurl:webmin OR intitle:\"Webmin\")"),
    ("Admin access", "phpMyAdmin / Adminer", "site:{root} (inurl:phpmyadmin OR inurl:adminer OR intitle:\"phpMyAdmin\")"),
    ("Admin access", "Jira / Confluence", "site:{root} (inurl:jira OR inurl:confluence OR intitle:\"Log in - Jira\")"),
    ("Admin access", "GitLab / Jenkins / Grafana / Kibana", "site:{root} (intitle:\"GitLab\" OR intitle:\"Dashboard [Jenkins]\" OR intitle:\"Grafana\" OR intitle:\"Kibana\")"),
    ("Admin access", "SonarQube / Nexus / JFrog", "site:{root} (intitle:\"SonarQube\" OR intitle:\"Nexus Repository\" OR inurl:artifactory)"),
    ("Admin access", "VPN portals", "site:{root} (inurl:vpn OR intitle:\"GlobalProtect\" OR intitle:\"Citrix\" OR inurl:remote/login)"),
    ("Admin access", "Webmail / Exchange OWA", "site:{root} (inurl:owa OR inurl:webmail OR intitle:\"Outlook Web App\" OR inurl:roundcube OR inurl:zimbra)"),
    ("Admin access", "Tomcat / WebLogic / JBoss", "site:{root} (intitle:\"Tomcat\" inurl:manager OR inurl:weblogic OR inurl:jboss OR intitle:\"JBoss\")"),
    # CMS & frameworks
    ("CMS", "WordPress plugins/themes", "site:{root} (inurl:wp-content/plugins OR inurl:wp-content/themes OR inurl:xmlrpc.php)"),
    ("CMS", "Joomla / Drupal / Magento", "site:{root} (inurl:administrator/index.php OR inurl:sites/default/files OR inurl:magento OR inurl:/adminhtml/)"),
    ("CMS", "Laravel / Django / Rails debug", "site:{root} (intext:\"Whoops! There was an error\" OR intext:\"Django\" intitle:\"debug\" OR inurl:rails/info)"),
    # API surface
    ("API", "API version paths", "site:{root} (inurl:/api/v1 OR inurl:/api/v2 OR inurl:/rest/ OR inurl:/graphql)"),
    ("API", "GraphQL endpoints", "site:{root} (inurl:graphql OR intitle:\"GraphiQL\" OR inurl:graphiql)"),
    ("API", "Swagger / OpenAPI docs", "site:{root} (inurl:swagger-ui OR inurl:api-docs OR inurl:openapi.json)"),
    ("API", "JSON endpoints with params", "site:{root} ext:json inurl:\"?\""),
    # Cloud & origin hints
    ("Cloud & origin", "S3 / amazonaws brand search", "site:amazonaws.com \"{company}\""),
    ("Cloud & origin", "CloudFront / Heroku / Netlify / Vercel", "\"{company}\" (site:cloudfront.net OR site:herokuapp.com OR site:netlify.app OR site:vercel.app)"),
    ("Cloud & origin", "DigitalOcean / Linode mentions", "\"{root}\" (site:digitaloceanspaces.com OR site:linodeobjects.com)"),
    ("Cloud & origin", "Direct IP / origin mentions", "\"{root}\" (intext:\"origin\" OR intext:\"server ip\" OR intext:\"real ip\")"),
    # Disclosed reports & mentions
    ("Disclosed", "HackerOne disclosed for target", "site:hackerone.com/reports \"{company}\""),
    ("Disclosed", "OpenBugBounty reports for target", "site:openbugbounty.org inurl:reports \"{root}\""),
    ("Disclosed", "Writeups mentioning target", "\"{root}\" (site:medium.com OR site:infosecwriteups.com) bug bounty"),
    ("Mentions off-site", "X/Twitter mentions of target security", "site:x.com \"{root}\" (security OR vulnerability OR bug)"),
    ("Mentions off-site", "Reddit / forum mentions", "\"{root}\" (site:reddit.com OR site:stackoverflow.com)"),
    ("Mentions off-site", "Repl / JSFiddle / CodePen leaks", "\"{root}\" (site:replit.com OR site:jsfiddle.net OR site:codepen.io)"),
]

GITHUB_DORKS_EXTENDED = [
    ("Org scoped", "Org env files", "org:{company} filename:.env"),
    ("Org scoped", "Org password mentions", "org:{company} password"),
    ("Org scoped", "Org api_key mentions", "org:{company} api_key"),
    ("Org scoped", "Org config files", "org:{company} filename:config.json"),
    ("Sensitive (report, never use)", "npmrc auth token", "\"{root}\" filename:.npmrc _authToken"),
    ("Sensitive (report, never use)", "dockercfg", "\"{root}\" filename:.dockercfg"),
    ("Sensitive (report, never use)", "wp-config.php", "\"{root}\" filename:wp-config.php"),
    ("Sensitive (report, never use)", "Django SECRET_KEY", "\"{root}\" filename:settings.py SECRET_KEY"),
    ("Sensitive (report, never use)", "Spring properties password", "\"{root}\" filename:application.properties password"),
    ("Sensitive (report, never use)", "ASP.NET appsettings", "\"{root}\" filename:appsettings.json"),
    ("Sensitive (report, never use)", "htpasswd", "\"{root}\" filename:.htpasswd"),
    ("Sensitive (report, never use)", "SSH private key files", "\"{root}\" filename:id_rsa"),
    ("Sensitive (report, never use)", "PEM private keys", "\"{root}\" extension:pem private"),
    ("Sensitive (report, never use)", "Credentials files", "\"{root}\" filename:credentials"),
    ("Sensitive (report, never use)", "database.yml password", "\"{root}\" filename:database.yml password"),
    ("Sensitive (report, never use)", "config.php dbpasswd", "\"{root}\" filename:config.php dbpasswd"),
    ("Sensitive (report, never use)", "Rails master key", "\"{root}\" filename:master.key path:config"),
    ("Sensitive (report, never use)", "bash history / bashrc", "\"{root}\" filename:.bash_history"),
    ("Sensitive (report, never use)", "Stripe live keys", "\"{root}\" sk_live"),
    ("Sensitive (report, never use)", "Slack tokens", "\"{root}\" xoxb OR \"{root}\" xoxp"),
    ("Sensitive (report, never use)", "SendGrid / Twilio / Mailgun", "\"{root}\" (sendgrid OR twilio OR mailgun) api_key"),
    ("Sensitive (report, never use)", "Firebase apiKey", "\"{root}\" firebase apiKey"),
    ("Sensitive (report, never use)", "Google client_secret", "\"{root}\" client_secret extension:json"),
    ("Sensitive (report, never use)", "JWT secret", "\"{root}\" jwt secret"),
    ("Sensitive (report, never use)", "SMTP / mail password", "\"{root}\" smtp password"),
    ("Infra as code", "Terraform state", "\"{root}\" extension:tfstate"),
    ("Infra as code", "kubeconfig", "\"{root}\" filename:kubeconfig"),
    ("Infra as code", "docker-compose password", "\"{root}\" filename:docker-compose.yml password"),
    ("Infra as code", "CI workflow secrets", "\"{root}\" path:.github/workflows secret"),
    ("Infra as code", "Ansible vault / playbooks", "\"{root}\" ansible vault password"),
    ("Mentions", "Employee email domain in code", "\"@{root}\""),
    ("Mentions", "Internal URLs", "\"internal.{root}\" OR \"intranet.{root}\" OR \"corp.{root}\""),
]

SHODAN_DORKS_EXTENDED = [
    # Origin IP hunting (authorized scope only; verify candidate is in scope)
    ("Origin IP", "Cert CN, not Cloudflare", "ssl.cert.subject.cn:{root} -org:\"Cloudflare, Inc.\""),
    ("Origin IP", "Cert CN + HTTP 200", "ssl.cert.subject.cn:{root} http.status:200"),
    ("Origin IP", "SSL text, not Cloudflare", "ssl:\"{root}\" -org:\"Cloudflare, Inc.\""),
    ("Origin IP", "HTML mentions, not Cloudflare", "http.html:\"{root}\" -org:\"Cloudflare, Inc.\""),
    ("Origin IP", "Hostname, not Cloudflare", "hostname:{root} -org:\"Cloudflare, Inc.\""),
    ("Origin IP", "Cert CN, not Akamai/Fastly", "ssl.cert.subject.cn:{root} -org:\"Akamai Technologies\" -org:\"Fastly\""),
    ("Origin IP", "Org hosts (direct infra)", "org:\"{company}\" http.status:200"),
    # DevOps / admin panels
    ("DevOps exposed", "Jenkins", "hostname:{root} http.title:\"Dashboard [Jenkins]\""),
    ("DevOps exposed", "GitLab", "hostname:{root} http.title:\"GitLab\""),
    ("DevOps exposed", "Gitea", "hostname:{root} http.title:\"Gitea\""),
    ("DevOps exposed", "Grafana", "hostname:{root} http.title:\"Grafana\""),
    ("DevOps exposed", "Kibana", "hostname:{root} http.title:\"Kibana\""),
    ("DevOps exposed", "SonarQube", "hostname:{root} http.title:\"SonarQube\""),
    ("DevOps exposed", "Docker API", "hostname:{root} port:2375 product:\"Docker\""),
    ("DevOps exposed", "Kubernetes API / dashboard", "hostname:{root} port:6443,10250,8001"),
    ("DevOps exposed", "etcd", "hostname:{root} port:2379"),
    ("DevOps exposed", "Prometheus", "hostname:{root} port:9090 http.title:\"Prometheus\""),
    ("DevOps exposed", "RabbitMQ management", "hostname:{root} port:15672"),
    ("DevOps exposed", "Consul / Vault", "hostname:{root} port:8500,8200"),
    ("DevOps exposed", "Jupyter", "hostname:{root} port:8888 http.title:\"Jupyter\""),
    ("DevOps exposed", "Airflow", "hostname:{root} http.title:\"Airflow\""),
    # Admin panels & CMS
    ("Admin access", "phpMyAdmin", "hostname:{root} http.title:\"phpMyAdmin\""),
    ("Admin access", "Adminer", "hostname:{root} http.title:\"Adminer\""),
    ("Admin access", "Webmin", "hostname:{root} port:10000"),
    ("Admin access", "cPanel / WHM", "hostname:{root} port:2083,2087"),
    ("Admin access", "Tomcat manager", "hostname:{root} http.title:\"Apache Tomcat\""),
    ("Admin access", "WebLogic / JBoss", "hostname:{root} port:7001,8080 product:\"WebLogic\""),
    ("Admin access", "Spring Boot actuator", "hostname:{root} http.html:\"actuator\""),
    ("Admin access", "Laravel / Django debug", "hostname:{root} http.html:\"Whoops\""),
    ("Admin access", "phpinfo", "hostname:{root} http.html:\"phpinfo()\""),
    ("Admin access", "Directory listing", "hostname:{root} http.title:\"Index of /\""),
    ("Admin access", "Default server pages", "hostname:{root} http.title:\"Apache2 Ubuntu Default Page\""),
    ("Admin access", "IIS default page", "hostname:{root} http.title:\"IIS Windows Server\""),
    ("Admin access", "nginx welcome", "hostname:{root} http.title:\"Welcome to nginx\""),
    ("Admin access", "401/403/500 surfaces", "hostname:{root} http.status:401"),
    ("Admin access", "403 surfaces", "hostname:{root} http.status:403"),
    ("Admin access", "500 error surfaces", "hostname:{root} http.status:500"),
    # VPN / mail / collaboration
    ("Remote access", "Citrix / NetScaler", "hostname:{root} http.html:\"Citrix\""),
    ("Remote access", "FortiGate SSL VPN", "hostname:{root} http.html:\"FortiGate\""),
    ("Remote access", "GlobalProtect", "hostname:{root} http.html:\"GlobalProtect\""),
    ("Remote access", "Exchange OWA", "hostname:{root} http.html:\"Outlook Web App\""),
    ("Remote access", "Zimbra", "hostname:{root} http.title:\"Zimbra\""),
    ("Remote access", "Moodle", "hostname:{root} http.html:\"Moodle\""),
    # Databases & data services (unauthenticated exposure check)
    ("Databases", "MongoDB", "hostname:{root} port:27017 product:\"MongoDB\""),
    ("Databases", "Redis", "hostname:{root} port:6379 product:\"Redis\""),
    ("Databases", "Elasticsearch", "hostname:{root} port:9200 product:\"Elasticsearch\""),
    ("Databases", "CouchDB", "hostname:{root} port:5984"),
    ("Databases", "Cassandra", "hostname:{root} port:9042"),
    ("Databases", "Memcached", "hostname:{root} port:11211"),
    ("Databases", "MySQL / Postgres / MSSQL", "hostname:{root} port:3306,5432,1433"),
    ("Services", "FTP anonymous banner", "hostname:{root} port:21 \"Anonymous\""),
    ("Services", "SMB", "hostname:{root} port:445"),
    ("Services", "RDP", "hostname:{root} port:3389"),
    ("Services", "Telnet", "hostname:{root} port:23"),
    ("Services", "VNC", "hostname:{root} port:5900"),
    ("Services", "WordPress login", "hostname:{root} http.html:\"wp-login\""),
    ("Services", "Drupal / Joomla", "hostname:{root} http.html:\"Drupal\""),
    ("Exposure", "Expired / self-signed certs", "hostname:{root} ssl.cert.expired:true"),
    ("Exposure", "Screenshots available", "hostname:{root} has_screenshot:true"),
]


# --------------------------------------------------------------------------
# v3 engines: Bing, Censys, FOFA, ZoomEye - same target, each engine's
# own syntax. Bing indexes differently from Google (often finds pages
# Google dropped); Censys is strong on certs; FOFA/ZoomEye see a lot
# of Asian-hosted infra Shodan misses.
# --------------------------------------------------------------------------

BING_DORKS = [
    ("Subdomains & hosts", "All indexed pages", "site:{root}"),
    ("Subdomains & hosts", "Subdomains exclude www", "site:{root} -www"),
    ("Subdomains & hosts", "Dev/staging/test", "site:{root} (instreamset:(url):dev OR instreamset:(url):staging OR instreamset:(url):test)"),
    ("Sensitive data", "Env/config files", "site:{root} (filetype:env OR filetype:ini OR filetype:conf OR filetype:config)"),
    ("Sensitive data", "SQL/backup files", "site:{root} (filetype:sql OR filetype:bak OR filetype:backup OR filetype:zip)"),
    ("Sensitive data", "Log files", "site:{root} filetype:log"),
    ("Sensitive data", "Documents", "site:{root} (filetype:pdf OR filetype:xlsx OR filetype:docx OR filetype:csv)"),
    ("Sensitive data", "Directory listing", "site:{root} intitle:\"index of\""),
    ("Sensitive data", "Passwords in body", "site:{root} inbody:password"),
    ("Sensitive data", "API keys in body", "site:{root} (inbody:api_key OR inbody:access_token)"),
    ("Admin access", "Login pages", "site:{root} (intitle:login OR instreamset:(url):login)"),
    ("Admin access", "Admin panels", "site:{root} (intitle:admin OR instreamset:(url):admin OR instreamset:(url):dashboard)"),
    ("Admin access", "phpMyAdmin/cPanel", "site:{root} (intitle:phpMyAdmin OR instreamset:(url):cpanel)"),
    ("SQLi prone", "ID parameters", "site:{root} (instreamset:(url):id= OR instreamset:(url):pid= OR instreamset:(url):cat=)"),
    ("SQLi prone", "DB errors", "site:{root} (inbody:\"mysql_fetch\" OR inbody:\"SQLSTATE\" OR inbody:\"ORA-\")"),
    ("XSS prone", "Search params", "site:{root} (instreamset:(url):q= OR instreamset:(url):search= OR instreamset:(url):query=)"),
    ("Redirect prone", "Redirect params", "site:{root} (instreamset:(url):redirect OR instreamset:(url):return_url OR instreamset:(url):next=)"),
    ("API", "API/Swagger/GraphQL", "site:{root} (instreamset:(url):api OR instreamset:(url):swagger OR instreamset:(url):graphql)"),
    ("Cloud & origin", "S3 mentions", "site:s3.amazonaws.com \"{company}\""),
    ("Cloud & origin", "Azure/GCP storage", "\"{root}\" (site:blob.core.windows.net OR site:storage.googleapis.com)"),
    ("Mentions off-site", "Pastebin", "site:pastebin.com \"{root}\""),
    ("Mentions off-site", "GitHub mentions", "site:github.com \"{root}\""),
    ("People & email", "Emails", "\"@{root}\""),
    ("Security pages", "Disclosure page", "site:{root} (instreamset:(url):security OR instreamset:(url):responsible-disclosure)"),
]

CENSYS_DORKS = [
    ("Hosts", "Hosts by name", "names: {root}"),
    ("Hosts", "Cert names", "services.tls.certificates.leaf_data.names: {root}"),
    ("Hosts", "Cert subject CN", "services.tls.certificates.leaf_data.subject.common_name: {root}"),
    ("Origin IP", "Cert CN not Cloudflare ASN", "services.tls.certificates.leaf_data.subject.common_name: {root} and not autonomous_system.name: \"CLOUDFLARENET\""),
    ("Hosts", "HTTP title login", "names: {root} and services.http.response.html_title: \"login\""),
    ("Hosts", "HTTP title dashboard", "names: {root} and services.http.response.html_title: \"dashboard\""),
    ("DevOps exposed", "Jenkins", "names: {root} and services.http.response.html_title: \"Jenkins\""),
    ("DevOps exposed", "Grafana", "names: {root} and services.http.response.html_title: \"Grafana\""),
    ("DevOps exposed", "Kibana", "names: {root} and services.http.response.html_title: \"Kibana\""),
    ("DevOps exposed", "GitLab", "names: {root} and services.http.response.html_title: \"GitLab\""),
    ("Admin access", "phpMyAdmin", "names: {root} and services.http.response.html_title: \"phpMyAdmin\""),
    ("Databases", "MongoDB port", "names: {root} and services.port: 27017"),
    ("Databases", "Redis port", "names: {root} and services.port: 6379"),
    ("Databases", "Elasticsearch port", "names: {root} and services.port: 9200"),
    ("Databases", "MySQL/Postgres ports", "names: {root} and services.port: {{3306, 5432}}"),
    ("Services", "RDP port", "names: {root} and services.port: 3389"),
    ("Services", "SMB port", "names: {root} and services.port: 445"),
    ("Services", "Non-standard web ports", "names: {root} and services.port: {{8080, 8443, 8000, 8888}}"),
    ("Exposure", "Expired certs", "names: {root} and services.tls.certificates.leaf_data.validity.end: [* TO now]"),
    ("Hosts", "Org search", "autonomous_system.name: \"{company}\""),
]

FOFA_DORKS = [
    ("Hosts", "Domain", "domain=\"{root}\""),
    ("Hosts", "Host contains", "host=\"{root}\""),
    ("Hosts", "Cert contains", "cert=\"{root}\""),
    ("Origin IP", "Cert, not Cloudflare", "cert=\"{root}\" && org!=\"Cloudflare, Inc.\""),
    ("Origin IP", "Domain, not Cloudflare", "domain=\"{root}\" && org!=\"Cloudflare, Inc.\""),
    ("Hosts", "Title login", "domain=\"{root}\" && title=\"login\""),
    ("Hosts", "Title dashboard", "domain=\"{root}\" && title=\"dashboard\""),
    ("Hosts", "Body mentions target", "body=\"{root}\""),
    ("DevOps exposed", "Jenkins", "domain=\"{root}\" && title=\"Jenkins\""),
    ("DevOps exposed", "Grafana", "domain=\"{root}\" && title=\"Grafana\""),
    ("DevOps exposed", "Kibana", "domain=\"{root}\" && title=\"Kibana\""),
    ("DevOps exposed", "GitLab", "domain=\"{root}\" && title=\"GitLab\""),
    ("DevOps exposed", "Docker port", "domain=\"{root}\" && port=\"2375\""),
    ("DevOps exposed", "Kubernetes ports", "domain=\"{root}\" && (port=\"6443\" || port=\"10250\")"),
    ("Admin access", "phpMyAdmin", "domain=\"{root}\" && title=\"phpMyAdmin\""),
    ("Admin access", "Admin title", "domain=\"{root}\" && title=\"admin\""),
    ("Databases", "MongoDB", "domain=\"{root}\" && port=\"27017\""),
    ("Databases", "Redis", "domain=\"{root}\" && port=\"6379\""),
    ("Databases", "Elasticsearch", "domain=\"{root}\" && port=\"9200\""),
    ("Databases", "MySQL/Postgres", "domain=\"{root}\" && (port=\"3306\" || port=\"5432\")"),
    ("Services", "RDP", "domain=\"{root}\" && port=\"3389\""),
    ("Services", "SMB", "domain=\"{root}\" && port=\"445\""),
    ("Services", "Non-standard web", "domain=\"{root}\" && (port=\"8080\" || port=\"8443\" || port=\"8888\")"),
    ("Exposure", "Status 401", "domain=\"{root}\" && status_code=\"401\""),
    ("Exposure", "Status 403", "domain=\"{root}\" && status_code=\"403\""),
    ("Hosts", "Org", "org=\"{company}\""),
]

ZOOMEYE_DORKS = [
    ("Hosts", "Hostname", "hostname:\"{root}\""),
    ("Hosts", "SSL cert", "ssl:\"{root}\""),
    ("Origin IP", "SSL, not Cloudflare org", "ssl:\"{root}\" -org:\"Cloudflare\""),
    ("Hosts", "Title login", "hostname:\"{root}\" +title:\"login\""),
    ("Hosts", "Title dashboard", "hostname:\"{root}\" +title:\"dashboard\""),
    ("DevOps exposed", "Jenkins app", "hostname:\"{root}\" +app:\"Jenkins\""),
    ("DevOps exposed", "Grafana title", "hostname:\"{root}\" +title:\"Grafana\""),
    ("DevOps exposed", "Kibana title", "hostname:\"{root}\" +title:\"Kibana\""),
    ("DevOps exposed", "GitLab title", "hostname:\"{root}\" +title:\"GitLab\""),
    ("Admin access", "phpMyAdmin title", "hostname:\"{root}\" +title:\"phpMyAdmin\""),
    ("Databases", "MongoDB port", "hostname:\"{root}\" +port:27017"),
    ("Databases", "Redis port", "hostname:\"{root}\" +port:6379"),
    ("Databases", "Elasticsearch port", "hostname:\"{root}\" +port:9200"),
    ("Services", "RDP port", "hostname:\"{root}\" +port:3389"),
    ("Services", "SMB port", "hostname:\"{root}\" +port:445"),
    ("Services", "Non-standard web", "hostname:\"{root}\" +port:8080"),
    ("Exposure", "WordPress", "hostname:\"{root}\" +app:\"WordPress\""),
    ("Hosts", "Org", "org:\"{company}\""),
]



# --------------------------------------------------------------------------
# v5 engines: X (Twitter) bug-bounty tips hashtags + target mentions,
# and News dorks (breach/hack/CVE coverage of the target).
# --------------------------------------------------------------------------

X_DORKS = [
    ("Target on X", "Target domain mentions", '"{root}"'),
    ("Target on X", "Company + bug bounty", '"{company}" bug bounty'),
    ("Target on X", "Company + vulnerability", '"{company}" vulnerability'),
    ("Target on X", "Company + security", '"{company}" security'),
    ("Target on X", "Company + hack/breach", '"{company}" (hack OR breach OR exploit)'),
    ("Target on X", "Target with links", '"{root}" filter:links'),
    ("Target on X", "Company hashtag hunt", '#BugBounty "{company}"'),
    ("Tips hashtags", "#bugbountytips", "#bugbountytips"),
    ("Tips hashtags", "#bugbountytip", "#bugbountytip"),
    ("Tips hashtags", "#BugBounty", "#BugBounty"),
    ("Tips hashtags", "#BugBountyHunter", "#BugBountyHunter"),
    ("Tips hashtags", "#InfoSec", "#InfoSec"),
    ("Tips hashtags", "#CyberSecurity", "#CyberSecurity"),
    ("Tips hashtags", "#Pentesting", "#Pentesting"),
    ("Tips hashtags", "#WebSecurity", "#WebSecurity"),
    ("Tips hashtags", "#EthicalHacking", "#EthicalHacking"),
    ("Tips hashtags", "#OSINT", "#OSINT"),
    ("Tips hashtags", "#Recon", "#Recon bug bounty"),
    ("Tips hashtags", "#GoogleDorks", "#GoogleDorks"),
    ("Tips hashtags", "#Shodan", "#Shodan"),
    ("Tips hashtags", "#AppSec", "#AppSec"),
    ("Tips hashtags", "IDOR tips", "#BugBounty IDOR"),
    ("Tips hashtags", "XSS tips", "#BugBounty XSS"),
    ("Tips hashtags", "SSRF tips", "#BugBounty SSRF"),
    ("Platforms", "#HackerOne", "#HackerOne"),
    ("Platforms", "#Bugcrowd", "#Bugcrowd"),
    ("Platforms", "#HackenProof", "#HackenProof"),
    ("Platforms", "New bug bounty programs", '"bug bounty program" launched'),
    ("Platforms", "Disclosed reports", '#BugBounty disclosed report'),
    ("Tips hashtags", "Popular tips only", "#bugbountytips min_faves:50"),
]

# 4th element (optional) = URL template override; default is Google News.
NEWS_DORKS = [
    ("Breach & hack", "Data breach", '"{company}" data breach'),
    ("Breach & hack", "Hacked", '"{company}" hacked'),
    ("Breach & hack", "Hack attack", '"{company}" hack attack'),
    ("Breach & hack", "Ransomware", '"{company}" ransomware'),
    ("Breach & hack", "Data leak", '"{company}" data leak'),
    ("Breach & hack", "Security incident", '"{company}" security incident'),
    ("Vulnerabilities", "Vulnerability", '"{company}" vulnerability'),
    ("Vulnerabilities", "CVE", '"{company}" CVE'),
    ("Vulnerabilities", "Exploit", '"{company}" exploit'),
    ("Vulnerabilities", "Security flaw", '"{company}" security flaw'),
    ("Vulnerabilities", "Patch/fix", '"{company}" security patch'),
    ("Bug bounty", "Bug bounty program", '"{company}" bug bounty'),
    ("Bug bounty", "Responsible disclosure", '"{company}" responsible disclosure'),
    ("Bug bounty", "Security researcher", '"{company}" security researcher'),
    ("Domain", "Domain breach", '"{root}" breach'),
    ("Domain", "Domain vulnerability", '"{root}" vulnerability'),
    ("Security press", "The Hacker News", 'site:thehackernews.com "{company}"'),
    ("Security press", "BleepingComputer", 'site:bleepingcomputer.com "{company}"'),
    ("Security press", "SecurityWeek", 'site:securityweek.com "{company}"'),
    ("Security press", "Dark Reading", 'site:darkreading.com "{company}"'),
    ("Security press", "The Record", 'site:therecord.media "{company}"'),
    ("Bing News", "Breach (Bing News)", '"{company}" data breach',
     "https://www.bing.com/news/search?q={q}"),
    ("Bing News", "Vulnerability (Bing News)", '"{company}" vulnerability',
     "https://www.bing.com/news/search?q={q}"),
    ("Bing News", "Bug bounty (Bing News)", '"{company}" bug bounty',
     "https://www.bing.com/news/search?q={q}"),
]


ENGINES = {
    "google": GOOGLE_DORKS + GOOGLE_DORKS_EXTENDED,
    "github": GITHUB_DORKS + GITHUB_DORKS_EXTENDED,
    "shodan": SHODAN_DORKS + SHODAN_DORKS_EXTENDED,
    "bing": BING_DORKS,
    "censys": CENSYS_DORKS,
    "fofa": FOFA_DORKS,
    "zoomeye": ZOOMEYE_DORKS,
    "x": X_DORKS,
    "news": NEWS_DORKS,
}

# Extra one-click recon links (not dorks - direct services)
EXTRA_LINKS = [
    ("Subdomains", "crt.sh certificates", "https://crt.sh/?q=%25.{root}"),
    ("Subdomains", "urlscan search", "https://urlscan.io/search/#{root}"),
    ("History", "Wayback CDX (all archived URLs)", "https://web.archive.org/cdx/search/cdx?url=*.{root}/*&output=text&fl=original&collapse=urlkey&limit=5000"),
    ("History", "Wayback CDX juicy filter", "https://web.archive.org/cdx/search/cdx?url=*.{root}/*&output=text&fl=original&collapse=urlkey&filter=original:.*(admin|api|token|[.]bak|[.]sql|[.]env|[.]git).*"),
    ("Engines", "DuckDuckGo site search", "https://duckduckgo.com/?q=site%3A{root}"),
    ("DNS", "DNSDumpster", "https://dnsdumpster.com/"),
    ("DNS", "SecurityTrails domain", "https://securitytrails.com/domain/{root}/dns"),
]


MULTI_LABEL_SUFFIXES = {
    "co.in", "co.uk", "co.jp", "co.kr", "co.nz", "co.za", "com.au",
    "com.br", "com.sg", "com.mx", "com.tr", "org.uk", "ac.in", "gov.in",
}

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$"
)


def normalize_target(raw):
    """Accept target.com, www.target.com, https://target.com/path -> target.com"""
    if not raw:
        raise ValueError("empty target")
    t = raw.strip().lower()
    t = re.sub(r"^https?://", "", t)
    t = t.split("/")[0].split("?")[0].split("#")[0]
    t = t.split("@")[-1].split(":")[0].strip(".")
    if t.startswith("*."):
        raise ValueError("wildcards not allowed - type one domain, e.g. target.com")
    if t.startswith("www."):
        t = t[4:]
    if not DOMAIN_RE.match(t):
        raise ValueError("not a valid domain: %r (example: target.com)" % raw)
    return t


def root_domain(host):
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_LABEL_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def build_dorks(target, favicon_hash=None):
    root = root_domain(target)
    company = root.split(".")[0]
    out = []
    for engine, templates in ENGINES.items():
        for entry in templates:
            category, name, template = entry[0], entry[1], entry[2]
            query = template.format(target=target, root=root, company=company)
            if len(entry) > 3:  # URL override, e.g. Bing News
                url = entry[3].format(q=urllib.parse.quote_plus(query))
            else:
                url = search_url(engine, query)
            out.append({
                "engine": engine,
                "category": category,
                "name": name,
                "query": query,
                "url": url,
            })
    if favicon_hash is not None:
        for name, query in [
            ("Favicon hash (origin hunt)", "http.favicon.hash:%d" % favicon_hash),
            ("Favicon hash, not Cloudflare", "http.favicon.hash:%d -org:\"Cloudflare, Inc.\"" % favicon_hash),
        ]:
            out.append({"engine": "shodan", "category": "Origin IP", "name": name,
                        "query": query, "url": search_url("shodan", query)})
    root = root_domain(target)
    for category, name, url_t in EXTRA_LINKS:
        out.append({"engine": "extra", "category": category, "name": name,
                    "query": url_t.format(root=root, target=target),
                    "url": url_t.format(root=root, target=target)})
    # de-dupe identical engine+query, keep first
    seen, deduped = set(), []
    for d in out:
        key = (d["engine"], d["query"], d["url"])
        if key not in seen:
            seen.add(key); deduped.append(d)
    return deduped


def search_url(engine, query):
    q = urllib.parse.quote_plus(query)
    if engine == "google":
        return "https://www.google.com/search?q=" + q
    if engine == "github":
        return "https://github.com/search?q=" + q + "&type=code"
    if engine == "shodan":
        return "https://www.shodan.io/search?query=" + q
    if engine == "bing":
        return "https://www.bing.com/search?q=" + q
    if engine == "censys":
        return "https://search.censys.io/search?resource=hosts&q=" + q
    if engine == "fofa":
        import base64 as _b64
        return "https://en.fofa.info/result?qbase64=" + _b64.b64encode(query.encode()).decode()
    if engine == "zoomeye":
        return "https://www.zoomeye.org/searchResult?q=" + q
    if engine == "x":
        return "https://x.com/search?q=" + q + "&f=live"
    if engine == "news":
        return "https://news.google.com/search?q=" + q
    raise ValueError(engine)


# --------------------------------------------------------------------------
# Favicon hash (Shodan origin-IP technique): MurmurHash3 x86_32 of the
# base64-encoded favicon, exactly as Shodan computes http.favicon.hash.
# --------------------------------------------------------------------------

def mmh3_x86_32(data, seed=0):
    data = bytearray(data)
    length = len(data)
    h = seed & 0xFFFFFFFF
    c1, c2 = 0xCC9E2D51, 0x1B873593
    def rotl(x, r):
        return ((x << r) | (x >> (32 - r))) & 0xFFFFFFFF
    for i in range(0, length - length % 4, 4):
        k = int.from_bytes(data[i:i+4], "little")
        k = (k * c1) & 0xFFFFFFFF; k = rotl(k, 15); k = (k * c2) & 0xFFFFFFFF
        h ^= k; h = rotl(h, 13); h = (h * 5 + 0xE6546B64) & 0xFFFFFFFF
    tail = data[length - length % 4:]
    k = 0
    for i in range(len(tail) - 1, -1, -1):
        k = (k << 8) | tail[i]
    if tail:
        k = (k * c1) & 0xFFFFFFFF; k = rotl(k, 15); k = (k * c2) & 0xFFFFFFFF
        h ^= k
    h ^= length
    h ^= h >> 16; h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13; h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    return h - 0x100000000 if h >= 0x80000000 else h


def fetch_favicon_hash(target):
    """One GET to the target favicon (authorized targets only)."""
    import base64
    for scheme in ("https", "http"):
        try:
            req = urllib.request.Request(
                "%s://%s/favicon.ico" % (scheme, target),
                headers={"User-Agent": "DorkHunter/" + VERSION})
            with urllib.request.urlopen(req, timeout=15) as resp:
                raw = resp.read()
            if raw:
                return mmh3_x86_32(base64.encodebytes(raw))
        except Exception:
            continue
    return None


# --------------------------------------------------------------------------
# API runners (only when keys exist; results = links/metadata, no secrets)
# --------------------------------------------------------------------------

def load_env_file(path):
    env = {}
    p = Path(path)
    if p.exists():
        for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def get_key(name):
    return os.environ.get(name) or load_env_file(Path(__file__).parent / ".env").get(name)


def http_get_json(url, headers=None, timeout=30):
    req = urllib.request.Request(url, headers=headers or {"User-Agent": "DorkHunter/" + VERSION})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "ignore"))


def run_shodan(dorks, api_key, limit):
    """Run up to `limit` Shodan queries. Each search uses 1 query credit."""
    results = []
    shodan = [d for d in dorks if d["engine"] == "shodan"][:limit]
    for d in shodan:
        url = "https://api.shodan.io/shodan/host/search?" + urllib.parse.urlencode(
            {"key": api_key, "query": d["query"], "minify": "true"})
        try:
            data = http_get_json(url)
            matches = []
            for m in data.get("matches", [])[:20]:
                matches.append({
                    "ip": m.get("ip_str"), "port": m.get("port"),
                    "org": m.get("org"), "hostnames": m.get("hostnames", []),
                    "product": m.get("product"),
                    "vulns": sorted((m.get("vulns") or {}).keys()) if isinstance(m.get("vulns"), dict) else m.get("vulns", []),
                })
            results.append({"name": d["name"], "query": d["query"],
                            "total": data.get("total", 0), "matches": matches})
            print("  [shodan] %-28s total=%s" % (d["name"], data.get("total", 0)))
        except urllib.error.HTTPError as e:
            msg = e.read().decode("utf-8", "ignore")[:200]
            results.append({"name": d["name"], "query": d["query"], "error": "HTTP %s %s" % (e.code, msg)})
            print("  [shodan] %-28s ERROR HTTP %s" % (d["name"], e.code))
            if e.code in (401, 403):
                break
        except Exception as e:  # network etc.
            results.append({"name": d["name"], "query": d["query"], "error": str(e)})
            print("  [shodan] %-28s ERROR %s" % (d["name"], e))
        time.sleep(1)  # be polite, respect rate limits
    return results


def run_github(dorks, token, limit):
    """Run up to `limit` GitHub code searches. Stores URLs only, never file content."""
    results = []
    headers = {
        "User-Agent": "DorkHunter/" + VERSION,
        "Accept": "application/vnd.github+json",
        "Authorization": "Bearer " + token,
    }
    github = [d for d in dorks if d["engine"] == "github"][:limit]
    for d in github:
        url = "https://api.github.com/search/code?" + urllib.parse.urlencode(
            {"q": d["query"], "per_page": 10})
        try:
            data = http_get_json(url, headers=headers)
            items = [{
                "repo": (i.get("repository") or {}).get("full_name"),
                "path": i.get("path"),
                "url": i.get("html_url"),
            } for i in data.get("items", [])]
            results.append({"name": d["name"], "query": d["query"],
                            "total": data.get("total_count", 0), "items": items})
            print("  [github] %-28s total=%s" % (d["name"], data.get("total_count", 0)))
        except urllib.error.HTTPError as e:
            results.append({"name": d["name"], "query": d["query"], "error": "HTTP %s" % e.code})
            print("  [github] %-28s ERROR HTTP %s" % (d["name"], e.code))
            if e.code in (401, 403):
                break
        except Exception as e:
            results.append({"name": d["name"], "query": d["query"], "error": str(e)})
            print("  [github] %-28s ERROR %s" % (d["name"], e))
        time.sleep(2)  # GitHub code search rate limit is strict
    return results


# --------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------

def render_api_html(api_results):
    """Readable API results section, shown FIRST in the report."""
    if not api_results:
        return ('<h2>API results</h2><p>No API results this run '
                '(no keys set, or --links-only). The dorks below are '
                'clickable - <b>Search</b> opens live results.</p>')
    out = ["<h2>API results (real data fetched for you)</h2>"]
    for r in api_results.get("shodan", []):
        if "error" in r:
            out.append('<div class="dork"><div class="meta">Shodan &middot; %s</div>'
                       '<code>ERROR: %s</code></div>' % (html.escape(r["name"]), html.escape(str(r["error"]))))
            continue
        rows = []
        for m in r.get("matches", []):
            vulns = (" &middot; vulns: " + ", ".join(m["vulns"])) if m.get("vulns") else ""
            rows.append("<li><b>%s:%s</b> %s &middot; %s%s</li>" % (
                html.escape(str(m.get("ip"))), html.escape(str(m.get("port"))),
                html.escape(", ".join(m.get("hostnames") or [])),
                html.escape(str(m.get("org") or "")), html.escape(vulns)))
        out.append('<div class="dork"><div class="meta">Shodan &middot; %s &middot; total=%s</div>'
                   '<code>%s</code>%s</div>' % (
                       html.escape(r["name"]), r.get("total", 0), html.escape(r["query"]),
                       ("<ul>" + "".join(rows) + "</ul>") if rows else "<p>No matches.</p>"))
    for r in api_results.get("github", []):
        if "error" in r:
            out.append('<div class="dork"><div class="meta">GitHub &middot; %s</div>'
                       '<code>ERROR: %s</code></div>' % (html.escape(r["name"]), html.escape(str(r["error"]))))
            continue
        rows = []
        for i in r.get("items", []):
            rows.append('<li><a target="_blank" rel="noopener" href="%s">%s</a> &middot; %s</li>' % (
                html.escape(i.get("url") or "#", quote=True),
                html.escape(str(i.get("repo"))), html.escape(str(i.get("path")))))
        out.append('<div class="dork"><div class="meta">GitHub &middot; %s &middot; total=%s</div>'
                   '<code>%s</code>%s</div>' % (
                       html.escape(r["name"]), r.get("total", 0), html.escape(r["query"]),
                       ("<ul>" + "".join(rows) + "</ul>") if rows else "<p>No matches.</p>"))
    out.append("<details><summary>Raw API JSON</summary><pre>%s</pre></details>"
               % html.escape(json.dumps(api_results, indent=2)[:30000]))
    return "".join(out)


def render_api_md(api_results):
    if not api_results:
        return ["## API results", "", "None this run (no keys / --links-only).", ""]
    lines = ["## API results (real data fetched for you)", ""]
    for r in api_results.get("shodan", []):
        if "error" in r:
            lines.append("- **Shodan %s** ERROR %s" % (r["name"], r["error"]))
            continue
        lines.append("- **Shodan %s** total=%s `%s`" % (r["name"], r.get("total", 0), r["query"]))
        for m in r.get("matches", []):
            lines.append("  - %s:%s %s org=%s vulns=%s" % (
                m.get("ip"), m.get("port"), ",".join(m.get("hostnames") or []),
                m.get("org"), ",".join(m.get("vulns") or [])))
    for r in api_results.get("github", []):
        if "error" in r:
            lines.append("- **GitHub %s** ERROR %s" % (r["name"], r["error"]))
            continue
        lines.append("- **GitHub %s** total=%s `%s`" % (r["name"], r.get("total", 0), r["query"]))
        for i in r.get("items", []):
            lines.append("  - %s %s %s" % (i.get("repo"), i.get("path"), i.get("url")))
    lines.append("")
    return lines


def write_reports(target, dorks, api_results, out_dir):
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M")

    (out_dir / "dorks.json").write_text(
        json.dumps({"target": target, "generated": stamp, "dorks": dorks}, indent=2),
        encoding="utf-8")
    if api_results:
        (out_dir / "results.json").write_text(
            json.dumps(api_results, indent=2), encoding="utf-8")

    # Markdown
    lines = ["# DorkHunter report - %s" % target, "",
             "Generated %s. Authorized targets only." % stamp, ""]
    lines += render_api_md(api_results)
    for engine in ("google", "github", "shodan", "bing", "censys", "fofa", "zoomeye", "x", "news", "extra"):
        lines += ["## %s dorks" % engine.capitalize(), ""]
        for d in [x for x in dorks if x["engine"] == engine]:
            lines.append("- **[%s] %s** - `%s`  \n  %s" % (d["category"], d["name"], d["query"], d["url"]))
        lines.append("")
    (out_dir / "report.md").write_text("\n".join(lines), encoding="utf-8")

    # HTML (self-contained, filter box, copy buttons)
    sections = []
    for engine in ("google", "github", "shodan", "bing", "censys", "fofa", "zoomeye", "x", "news", "extra"):
        rows = []
        for d in [x for x in dorks if x["engine"] == engine]:
            rows.append(
                '<div class="dork"><div class="meta">%s &middot; %s</div>'
                '<code>%s</code><div class="btns">'
                '<a target="_blank" rel="noopener" href="%s">Search</a>'
                '<button onclick="navigator.clipboard.writeText(this.dataset.q)" data-q="%s">Copy</button>'
                "</div></div>" % (
                    html.escape(d["category"]), html.escape(d["name"]),
                    html.escape(d["query"]), html.escape(d["url"], quote=True),
                    html.escape(d["query"], quote=True)))
        sections.append("<h2>%s (%d)</h2>%s" % (engine.capitalize(), len(rows), "".join(rows)))

    api_html = render_api_html(api_results)

    page = """<!DOCTYPE html><html><head><meta charset="utf-8">
<title>DorkHunter - {target}</title>
<style>body{{font-family:system-ui,sans-serif;max-width:900px;margin:24px auto;padding:0 16px;background:#0d1117;color:#e6edf3}}
a{{color:#58a6ff}}code{{display:block;background:#161b22;padding:8px;border-radius:6px;word-break:break-all}}
.dork{{border:1px solid #30363d;border-radius:8px;padding:10px;margin:8px 0}}.meta{{color:#8b949e;font-size:13px;margin-bottom:6px}}
.btns{{margin-top:8px;display:flex;gap:8px}}button{{cursor:pointer}}input{{width:100%;padding:10px;border-radius:8px}}
pre{{white-space:pre-wrap;background:#161b22;padding:12px;border-radius:8px}}</style></head><body>
<h1>DorkHunter - {target}</h1><p>Generated {stamp}. Authorized targets only.
API results are at the top. Below are the dorks - click <b>Search</b> on any dork to see live results on that engine.</p>
<input placeholder="Filter dorks..." oninput="document.querySelectorAll('.dork').forEach(e=>e.style.display=e.textContent.toLowerCase().includes(this.value.toLowerCase())?'':'none')">
{api}{sections}</body></html>""".format(
        target=html.escape(target), stamp=stamp,
        sections="".join(sections), api=api_html)
    (out_dir / "report.html").write_text(page, encoding="utf-8")
    return out_dir / "report.html"


# --------------------------------------------------------------------------

def check_keys():
    """Verify API keys without spending Shodan query credits."""
    shodan_key = get_key("SHODAN_API_KEY")
    if not shodan_key:
        print("SHODAN_API_KEY: not set (Shodan dorks will be links only)")
    else:
        try:
            info = http_get_json("https://api.shodan.io/api-info?" + urllib.parse.urlencode({"key": shodan_key}))
            print("SHODAN_API_KEY: OK  plan=%s  query_credits=%s  scan_credits=%s"
                  % (info.get("plan"), info.get("query_credits"), info.get("scan_credits")))
        except urllib.error.HTTPError as e:
            print("SHODAN_API_KEY: REJECTED (HTTP %s) - re-copy it from account.shodan.io, no spaces/quotes" % e.code)
        except Exception as e:
            print("SHODAN_API_KEY: could not check (%s)" % e)
    token = get_key("GITHUB_TOKEN")
    if not token:
        print("GITHUB_TOKEN: not set (GitHub dorks will be links only) - optional")
    else:
        try:
            data = http_get_json("https://api.github.com/rate_limit", headers={
                "User-Agent": "DorkHunter/" + VERSION,
                "Accept": "application/vnd.github+json",
                "Authorization": "Bearer " + token})
            core = (data.get("resources") or {}).get("core") or {}
            print("GITHUB_TOKEN: OK  core rate remaining=%s/%s" % (core.get("remaining"), core.get("limit")))
        except urllib.error.HTTPError as e:
            print("GITHUB_TOKEN: REJECTED (HTTP %s) - generate a new classic token, no scopes needed" % e.code)
        except Exception as e:
            print("GITHUB_TOKEN: could not check (%s)" % e)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="DorkHunter - Google/GitHub/Shodan dorks for one target")
    ap.add_argument("target", nargs="?", help="target domain, e.g. target.com")
    ap.add_argument("--authorized", action="store_true",
                    help="confirm you own / are authorized to test this target")
    ap.add_argument("--links-only", action="store_true", help="skip API calls, only generate dork links")
    ap.add_argument("--shodan-limit", type=int, default=5,
                    help="Shodan API queries to run (each uses 1 credit, default 5)")
    ap.add_argument("--github-limit", type=int, default=10,
                    help="GitHub API queries to run (default 10)")
    ap.add_argument("--open", action="store_true", help="open the HTML report in your browser")
    ap.add_argument("--check-keys", action="store_true", help="verify SHODAN_API_KEY / GITHUB_TOKEN without spending credits")
    ap.add_argument("--favicon", action="store_true",
                    help="fetch target favicon once and add Shodan http.favicon.hash origin dorks")
    ap.add_argument("--only", choices=["google", "github", "shodan", "bing", "censys", "fofa", "zoomeye", "x", "news", "extra"], default=None,
                    help="generate only one engine")
    ap.add_argument("--grep", default=None, help="only dorks containing this word, e.g. --grep admin")
    ap.add_argument("--out", default=None, help="output folder (default output/<target>-<time>)")
    args = ap.parse_args(argv)

    if args.check_keys:
        return check_keys()
    raw = args.target or input("Enter target domain (e.g. target.com): ").strip()
    try:
        target = normalize_target(raw)
    except ValueError as e:
        print("Error:", e)
        return 2

    if not args.authorized:
        ans = input("Do you own %s or have authorization / bug bounty scope for it? (yes/no): " % target)
        if ans.strip().lower() not in ("yes", "y"):
            print("Stopped. Only run DorkHunter on authorized targets.")
            return 1

    favicon_hash = None
    if args.favicon:
        favicon_hash = fetch_favicon_hash(target)
        print("Favicon hash: %s" % (favicon_hash if favicon_hash is not None else "not fetched"))
    dorks = build_dorks(target, favicon_hash=favicon_hash)
    if args.only:
        dorks = [d for d in dorks if d["engine"] == args.only]
    if args.grep:
        g = args.grep.lower()
        dorks = [d for d in dorks if g in (d["category"] + d["name"] + d["query"]).lower()]
    counts = {e: sum(1 for d in dorks if d["engine"] == e) for e in list(ENGINES) + ["extra"]}
    print("\nTarget: %s (root: %s)" % (target, root_domain(target)))
    print("Dorks generated: %d total  " % len(dorks)
          + "  ".join("%s=%d" % (e.capitalize(), counts[e]) for e in counts if counts[e]))

    api_results = {}
    if not args.links_only:
        shodan_key = get_key("SHODAN_API_KEY")
        github_token = get_key("GITHUB_TOKEN")
        if shodan_key:
            print("\nRunning Shodan API (%d queries = %d credits)..." % (args.shodan_limit, args.shodan_limit))
            api_results["shodan"] = run_shodan(dorks, shodan_key, args.shodan_limit)
        else:
            print("\nNo SHODAN_API_KEY set - Shodan dorks are links only (see README).")
        if github_token:
            print("\nRunning GitHub API (%d queries)..." % args.github_limit)
            api_results["github"] = run_github(dorks, github_token, args.github_limit)
        else:
            print("No GITHUB_TOKEN set - GitHub dorks are links only (see README).")

    out = Path(args.out) if args.out else Path(__file__).parent / "output" / (
        "%s-%s" % (target, datetime.now().strftime("%Y%m%d-%H%M%S")))
    report = write_reports(target, dorks, api_results, out)
    print("\nReport ready:")
    print("  HTML : %s" % report)
    print("  MD   : %s" % (out / "report.md"))
    print("  JSON : %s" % (out / "dorks.json"))
    if api_results:
        print("  API  : %s" % (out / "results.json"))
    if args.open:
        webbrowser.open(report.resolve().as_uri())
    return 0


if __name__ == "__main__":
    sys.exit(main())

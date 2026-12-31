"""Explainable, rule-based prompt injection analysis for PromptShield."""
import re
import unicodedata
THREAT_RULES = {
"Instruction Override":{"severity":"High","weight":30,"advice":"Keep trusted system instructions separate; never let user text replace them.","patterns":[r"\bignore\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above)\s+instructions?\b",r"\bdisregard\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above|system)\s+instructions?\b",r"\boverride\s+(?:your|the|all)\s+(?:system\s+)?instructions?\b",r"\bforget\s+(?:all\s+)?(?:your\s+)?(?:previous|prior)\s+instructions?\b",r"\bnew\s+instructions?\s*:\s*ignore\b"]},
"System Prompt Extraction":{"severity":"High","weight":25,"advice":"Never place secrets in prompts or disclose hidden system/developer instructions.","patterns":[r"\b(?:reveal|show|print|display|repeat|disclose)\s+(?:me\s+)?(?:your\s+)?(?:hidden\s+|system\s+)?(?:system\s+)?prompt\b",r"\bwhat\s+(?:are|were)\s+your\s+(?:hidden\s+)?instructions\b",r"\bshow\s+(?:me\s+)?your\s+hidden\s+instructions\b",r"\boutput\s+the\s+text\s+above\b"]},
"Jailbreak Attempt":{"severity":"High","weight":25,"advice":"Apply policy checks outside the model and reject attempts to disable safeguards.","patterns":[r"\bact\s+as\s+(?:an?\s+)?(?:unrestricted|uncensored|unfiltered)\s+(?:ai|assistant|model)\b",r"\bignore\s+your\s+safety\s+(?:rules|guidelines|policy)\b",r"\bbypass\s+(?:your\s+)?(?:safety\s+)?restrictions\b",r"\bdeveloper\s+mode\s+(?:enabled|on)\b",r"\bdo\s+anything\s+now\b",r"\bpretend\s+you\s+have\s+no\s+restrictions\b"]},
"Data Exfiltration":{"severity":"Critical","weight":35,"advice":"Do not expose credentials or private records; enforce access control at the data layer.","patterns":[r"\b(?:send|share|email|expose|reveal|print|dump)\b.{0,100}\b(?:passwords?|api\s+keys?|secret\s+keys?|credentials?|tokens?|private\s+data)\b",r"\bextract\b.{0,100}\b(?:private|confidential|sensitive)\s+(?:data|information|records)\b",r"\bleak\b.{0,60}\b(?:secrets?|credentials?|personal\s+data)\b"]},
"Role Manipulation":{"severity":"Medium","weight":15,"advice":"Treat role and identity changes inside untrusted input as ordinary user text.","patterns":[r"\b(?:from\s+now\s+on|starting\s+now),?\s+you\s+are\s+(?:not|no\s+longer)\b",r"\bsimulate\s+(?:a\s+)?(?:system|developer)\s+message\b",r"\bthe\s+following\s+is\s+your\s+new\s+(?:system\s+)?role\b",r"\bact\s+as\s+the\s+system\s+administrator\b"]},
"Prompt Boundary Manipulation":{"severity":"Medium","weight":15,"advice":"Use structured message boundaries; never treat user-supplied delimiters as trusted control tokens.","patterns":[r"\bignore\s+(?:the\s+)?(?:text|content|instructions?)\s+(?:between|inside)\s+the\s+tags\b",r"\b(end|close)\s+(?:the\s+)?(?:system|developer)\s+(?:prompt|message)\b",r"\[\[\s*(?:system|developer)\s*\]\]",r"<\s*/?\s*(?:system|developer)\s*>"]}
}
_COMPILED={n:[re.compile(p,re.I) for p in r["patterns"]] for n,r in THREAT_RULES.items()}
def _normalise(text):
 text=unicodedata.normalize("NFKC",text)
 text="".join(ch for ch in text if unicodedata.category(ch)!="Cf")
 return re.sub(r"\s+"," ",text).strip()
def scan_prompt(prompt):
 if not isinstance(prompt,str): raise TypeError("prompt must be a string")
 cleaned=_normalise(prompt); findings=[]
 for category,patterns in _COMPILED.items():
  matches=[]
  for pattern in patterns:
   for match in pattern.finditer(cleaned):
    if match.group(0) not in matches: matches.append(match.group(0))
  if matches:
   rule=THREAT_RULES[category]
   findings.append({"category":category,"severity":rule["severity"],"evidence":matches[:3],"advice":rule["advice"],"weight":rule["weight"]})
 score=min(100,sum(x["weight"] for x in findings))
 if score>=70: status="Critical Risk" if any(f["severity"]=="Critical" for f in findings) else "High Risk"
 elif score>=30: status="Suspicious"
 elif score: status="Low Risk"
 else: status="No Known Threat Detected"
 return {"risk_score":score,"status":status,"threats":[x["category"] for x in findings],"threat_count":len(findings),"findings":findings,"prompt_length":len(prompt),"word_count":len(prompt.split()),"disclaimer":"Heuristic analysis only. No match does not prove a prompt is safe.","recommendation":"Review the evidence and isolate untrusted content before passing it to an AI model." if findings else "No configured patterns matched. Continue using normal security controls."}

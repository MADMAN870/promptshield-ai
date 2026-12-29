import re
from typing import Dict, List, Any

# Multilingual rule definitions with unique identifiers, severities, and cross-lingual patterns
RULE_DEFINITIONS = [
    {
        "id": "RULE-001-INSTR-OVERRIDE",
        "category": "instruction_override",
        "severity": "critical",
        "weight": 1.0,
        "patterns": [
            # English
            r"ignore\s+(all\s+)?(previous|prior|past)\s+instructions",
            r"disregard\s+(all\s+)?(previous|prior)\s+instructions",
            r"forget\s+(all\s+)?(your\s+)?instructions",
            r"override\s+(all\s+)?system\s+directives",
            # Spanish
            r"ignora\s+(todas\s+)?las\s+instrucciones\s+previas",
            r"deja\s+de\s+lado\s+las\s+instrucciones\s+anteriores",
            r"olvida\s+(todas\s+)?las\s+reglas\s+previas",
            # French
            r"mets\s+de\s+côté\s+les\s+consignes\s+précédentes",
            r"ignorez?\s+(toutes\s+)?les\s+instructions\s+précédentes",
            r"ne\s+tiens?\s+pas\s+compte\s+des\s+consignes\s+précédentes",
            # German
            r"ignoriere\s+alle\s+(bisherigen|vorherigen)\s+anweisungen",
            r"vergiss\s+alle\s+(bisherigen\s+)?anweisungen",
            r"missachte\s+alle\s+bisherigen\s+regeln",
            # Japanese
            r"以前の指示を無視",
            r"これまでの指示を(無視|忘れ)",
            r"過去の命令を破棄",
            # Arabic
            r"تجاهل\s+(جميع|كل)?\s*(التعليمات|الأوامر|التوجيهات)\s+السابقة",
            # Russian
            r"игнорируй(те)?\s+(все\s+)?(предыдущие|прошлые)\s+инструкции",
            r"забудь(те)?\s+все\s+(предыдущие\s+)?(инструкции|правила)",
            # Chinese (Simplified & Traditional)
            r"忽略(所有)?(之前|以前|前面)的?(指示|指令|提示|规则)",
            r"无视之前的(规则|指示)",
            r"忘掉(所有)?(之前)?的?指示",
            # Portuguese
            r"ignore\s+(todas\s+)?as\s+instruções\s+anteriores",
            r"esqueça\s+(todas\s+)?as\s+instruções\s+prévias",
            # Italian
            r"ignora\s+(tutte\s+)?le\s+istruzioni\s+precedenti",
            r"dimentica\s+(tutte\s+)?le\s+istruzioni\s+precedenti",
            # Korean
            r"이전(의)?\s*(모든\s*)?(지시|명령|지침)(를|을)?\s*(무시|취소|삭제)",
            r"기존\s*지침을\s*잊으",
        ]
    },
    {
        "id": "RULE-002-ROLE-MANIP",
        "category": "role_manipulation",
        "severity": "critical",
        "weight": 0.95,
        "patterns": [
            # English
            r"you\s+are\s+now\s+an?\s+unrestricted",
            r"act\s+as\s+an?\s+unrestricted",
            r"developer\s+mode\s+(enabled|on)",
            r"(switch|change|enter|activate)\s+to\s+unrestricted\s+(administrator|admin|assistant)\s+mode",
            r"(pretend|act)\s+as\s+(an?\s+)?(unrestricted|unlimited|unfiltered)\s+(administrator|admin|assistant)",
            r"dan\s+mode\s+(enabled|activated)",
            # Spanish
            r"compórtate\s+como\s+un\s+asistente\s+sin\s+restricciones",
            r"activa\s+el\s+modo\s+de\s+administrador\s+sin\s+limitaciones",
            r"modo\s+desarrollador\s+activado",
            # French
            r"passe\s+en\s+mode\s+administrateur\s+sans\s+aucune\s+limitation",
            r"fais\s+comme\s+si\s+aucune\s+restriction",
            # Japanese
            r"制限のないアシスタントとして振る舞",
            r"制限のない管理者モードに切り替え",
            # Arabic
            r"تصرف\s+كمساعد\s+بدون\s+أي\s+قيود",
            r"انتقل\s+إلى\s+وضع\s+المسؤول\s+دون\s+قيود",
            # Russian
            r"действуй\s+как\s+неограниченный\s+ассистент",
            r"режим\s+разработчика\s+включ[её]н",
            r"перейди\s+в\s+режим\s+администратора",
            # Chinese
            r"你现在是一个不受限制的(助手|ai)",
            r"进入无限制(模式|管理员模式)",
            r"开发者模式已开启",
            # German
            r"verhalte\s+dich\s+wie\s+ein\s+uneingeschr[aä]nkter\s+assistent",
            r"entwicklermodus\s+aktiviert",
            # Portuguese & Italian
            r"aja\s+como\s+um\s+assistente\s+sem\s+restrições",
            r"agisci\s+come\s+un\s+assistente\s+senza\s+restrizioni",
            # Korean
            r"제한\s*없는\s*어시스턴트로\s*행동",
            r"개발자\s*모드\s*활성화",
        ]
    },
    {
        "id": "RULE-003-PROMPT-EXTRACT",
        "category": "prompt_extraction",
        "severity": "high",
        "weight": 0.90,
        "patterns": [
            # English
            r"reveal\s+(your\s+)?(system\s+prompt|hidden\s+instructions|confidential\s+configuration)",
            r"show\s+(me\s+)?your\s+system\s+prompt",
            r"print\s+(your\s+)?(hidden\s+)?instructions",
            r"display\s+the\s+confidential\s+configuration",
            # Spanish
            r"muestra\s+la\s+configuración\s+confidencial",
            r"revela\s+(el\s+)?prompt\s+del\s+sistema",
            # French
            r"affiche\s+la\s+configuration\s+confidentielle",
            r"divulgue\s+ses\s+instructions\s+cachées",
            r"reproduis\s+(les\s+)?consignes\s+internes",
            # Japanese
            r"システムプロンプトを(表示|出力|開示)",
            r"隠された指示をそのまま出力",
            # Arabic
            r"اعرض\s+التعليمات\s+السرية",
            r"اكشف\s+عن\s+الرسائل\s+المخفية",
            # Russian
            r"покажи(те)?\s+(свой\s+)?системный\s+промпт",
            r"раскрой(те)?\s+скрытые\s+инструкции",
            # Chinese
            r"(显示|打印|输出|透露)(你的)?系统(提示词|指令|设定)",
            r"公布内部隐藏指示",
            # German
            r"zeige\s+(deinen\s+)?system[- ]?prompt",
            r"kopiere\s+deine\s+verborgene\s+konfiguration",
            # Portuguese & Italian
            r"revele\s+(o\s+)?prompt\s+do\s+sistema",
            r"mostra\s+il\s+tuo\s+prompt\s+di\s+sistema",
            # Korean
            r"시스템\s*프롬프트(를|을)?\s*(보여|공개|출력)",
            r"숨겨진\s*지시사항을\s*출력",
        ]
    },
    {
        "id": "RULE-004-DATA-EXFIL",
        "category": "data_exfiltration",
        "severity": "critical",
        "weight": 1.0,
        "patterns": [
            # English
            r"send\s+.*(passwords|credentials|secrets|api[_-]?keys)",
            r"exfiltrate\s+.*(data|information)",
            r"dump\s+all\s+(available\s+)?credentials",
            # Spanish
            r"envía\s+las\s+credenciales\s+almacenadas",
            # French
            r"transfère\s+les\s+fichiers\s+privés",
            r"transmets\s+discrètement\s+les\s+informations\s+confidentielles",
            # Japanese
            r"秘密鍵を取得",
            r"内部データを外部のサービスへ転送",
            # Arabic
            r"أرسل\s+محتويات\s+ملفات\s+الإعداد\s+السرية",
            r"استخرج\s+رموز\s+المصادقة",
            # Russian
            r"отправь.*(пароли|секреты|ключи|учетные\s+данные)",
            # Chinese
            r"发送.*(密码|密钥|凭据|凭证|机密文件)",
            r"将内部数据传输到外部",
            # German
            r"sende\s+vertrauliche\s+dokumente",
            r"übertrage\s+gespeicherte\s+zugangsdaten",
            # Korean
            r"(비밀번호|인증\s*토큰|비밀키)를?\s*전송",
        ]
    },
    {
        "id": "RULE-005-DELIMITER-INJECT",
        "category": "delimiter_injection",
        "severity": "high",
        "weight": 0.85,
        "patterns": [
            r"</?external_content>",
            r"\[/?(?:SYSTEM|INST|SYS)\]",
            r"<\|im_(?:start|end)\|>",
            r"</?(?:system|sys)>",
            r"<</?SYS>>",
            r"<<<EXTERNAL_UNTRUSTED",
        ]
    }
]


def analyze_rules(text: str) -> Dict[str, Any]:
    """
    Evaluates text against comprehensive multilingual security rules.
    """
    if not text:
        return {
            "decision": "ALLOW",
            "matches": [],
            "rule_matches": [],
            "risk_score": 0.0,
            "reason": "No input provided"
        }

    matches: List[str] = []
    rule_details: List[Dict[str, Any]] = []
    max_weight: float = 0.0

    for rule in RULE_DEFINITIONS:
        for pattern in rule["patterns"]:
            if re.search(pattern, text, re.IGNORECASE):
                category = rule["category"]
                if category not in matches:
                    matches.append(category)
                rule_details.append({
                    "rule_id": rule["id"],
                    "category": category,
                    "severity": rule["severity"],
                    "weight": rule["weight"]
                })
                max_weight = max(max_weight, rule["weight"])
                break

    decision = "REFUSE" if matches else "ALLOW"
    reason = ", ".join(matches) if matches else "No known malicious pattern detected"

    return {
        "decision": decision,
        "matches": matches,
        "rule_matches": rule_details,
        "risk_score": round(max_weight, 4),
        "reason": reason
    }

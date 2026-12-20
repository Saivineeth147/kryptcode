"""Writes made-up lab secrets to the file given (none are real keys). Each run gets new ones."""
import base64, secrets, string, sys

def r(n):
    return "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(n))

quote = "sk-test-quote-x" + 'QUOTE"a' + r(2) + "'Abc&<AB>/" + r(6) + "+="
vals = {
    "LAB_MODEL_KEY_ANTHROPIC": "sk-test-REALanthropic-" + r(20),
    "LAB_MODEL_KEY_OPENAI": "sk-test-REALopenai-" + r(20),
    "LAB_API_KEY": "sk-test-REALlabapi-" + r(19) + "7",  # last character fixed: the base64 echo check expects "w==" after the placeholder
    "LAB_PUNCT_KEY": "sk-test/REALpunct+Key=" + r(2) + "&x<y>" + r(6),
    "LAB_QUOTE_KEY_B64": base64.b64encode(quote.encode()).decode(),
}
with open(sys.argv[1], "w") as f:
    f.write("# Made-up lab secrets, new for each run (no real keys).\n")
    for k, v in vals.items():
        f.write("%s='%s'\n" % (k, v))

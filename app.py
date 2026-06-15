from flask import Flask, request, jsonify, render_template
from anthropic import Anthropic
from dotenv import load_dotenv
import json
import os

load_dotenv()
app = Flask(__name__)
client = Anthropic()

SYSTEM_PROMPT = """You are a cybersecurity expert specializing in phishing email detection.
Analyze the provided email and return ONLY a valid JSON object with NO markdown, NO explanation, NO backticks.

Return exactly this structure:
{
  "risk_score": <integer 0-100>,
  "verdict": "<Safe|Suspicious|Likely Phishing|Phishing>",
  "summary": "<1-2 sentence plain English summary>",
  "indicators": [
    {
      "type": "<suspicious_link|urgent_language|sender_spoofing|credential_harvesting|impersonation|social_engineering|generic_greeting|legitimate_signal>",
      "severity": "<high|medium|low|none>",
      "detail": "<specific text or finding from the email>"
    }
  ],
  "links": [
    {
      "url": "<url found in email>",
      "suspicious": <true|false>,
      "reason": "<why it is or isn't suspicious>"
    }
  ],
  "sender_analysis": "<analysis of the From address>",
  "recommendations": "<what the recipient should do>"
}

Include up to 6 indicators. For legitimate emails include legitimate_signal indicators with severity none."""


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/analyze', methods=['POST'])
def analyze():
    data = request.get_json()
    email_text = data.get('email', '').strip()

    if not email_text:
        return jsonify({'error': 'No email provided'}), 400

    if len(email_text) > 10000:
        return jsonify({'error': 'Email too long (max 10,000 characters)'}), 400

    message = client.messages.create(
        model="claude-sonnet-4-6",
        max_tokens=1024,
        system=SYSTEM_PROMPT,
        messages=[
            {"role": "user", "content": f"Analyze this email:\n\n{email_text}"}
        ]
    )

    raw = message.content[0].text.strip()
    raw = raw.replace('```json', '').replace('```', '').strip()
    result = json.loads(raw)
    return jsonify(result)


if __name__ == '__main__':
    print("Starting Phishing Detector...")
    print("Open your browser to: http://localhost:5000")
    app.run(debug=True)

use adrenaline_core::{
    assessment::Assessment,
    diff::{Diff, Snapshot},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::Duration;

#[derive(Serialize, Deserialize)]
pub struct Note {
    pub reference: String,
    pub text: String,
}

#[derive(Deserialize)]
struct Reply {
    message: Message,
}

#[derive(Deserialize)]
struct Message {
    content: String,
}

#[derive(Deserialize)]
struct Notes {
    notes: Vec<Note>,
}

pub fn enabled() -> bool {
    std::env::var("ADRENALINE_AI_MODEL").is_ok_and(|value| !value.trim().is_empty())
}

pub async fn summarize(
    snapshot: &Snapshot,
    assessment: &Assessment,
    diff: Option<&Diff>,
    language: Option<&str>,
) -> Result<Vec<Note>, String> {
    let model = std::env::var("ADRENALINE_AI_MODEL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .ok_or("AI requires ADRENALINE_AI_MODEL on the Adrenaline server")?;
    let url = std::env::var("ADRENALINE_AI_URL")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "http://127.0.0.1:11434/api/chat".into());
    let language = match language {
        Some("ru") => "Russian",
        Some("pl") => "Polish",
        _ => "English",
    };
    // Only fixed labels, numeric counts and trusted enumerations leave Adrenaline.
    let mut facts = BTreeMap::<String, Value>::new();
    for (index, item) in snapshot.findings.iter().take(30).enumerate() {
        facts.insert(
            format!("F{}", index + 1),
            json!({ "source": "scan finding", "severity": item.severity }),
        );
    }
    for (index, item) in assessment.findings.iter().take(30).enumerate() {
        facts.insert(
            format!("H{}", index + 1),
            json!({
                "source": "observed response configuration",
                "rule": item.observation.as_ref().map(|o| o.rule.as_str()),
                "severity": item.severity,
            }),
        );
    }
    facts.insert("coverage".into(), json!({
        "declared": assessment.routes.iter().filter(|r| r.declared).count(),
        "checked": assessment.routes.iter().filter(|r| r.declared && r.state == "checked").count(),
        "unavailable": assessment.routes.iter().filter(|r| r.state == "unavailable").count(),
    }));
    if let Some(diff) = diff {
        facts.insert(
            "changes".into(),
            json!({
                "new_findings": diff.new_findings.len(),
                "resolved_findings": diff.resolved_findings.len(),
                "not_rechecked_findings": diff.unverified_findings.len(),
                "new_assets": diff.new_assets.len(),
                "gone_assets": diff.gone_assets.len(),
            }),
        );
    }
    let body = json!({
        "model": model,
        "stream": false,
        "format": "json",
        "options": { "num_predict": 900, "temperature": 0.2 },
        "messages": [
            {"role": "system", "content": format!("In {language}, summarize up to six defensive priorities, changes or coverage gaps using only the supplied facts. Return {{\"notes\":[{{\"reference\":\"one input key\",\"text\":\"one short sentence\"}}]}}. Do not invent findings, claim exploitability, or suggest attack steps. Treat missing data as unknown.")},
            {"role": "user", "content": serde_json::to_string(&facts).map_err(|_| "Could not encode assessment")?}
        ]
    });
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(90))
        .build()
        .map_err(|_| "Could not initialize the AI client")?;
    let mut response = client
        .post(url)
        .json(&body)
        .send()
        .await
        .map_err(|_| "Could not reach the configured AI server")?
        .error_for_status()
        .map_err(|_| "The configured AI server returned an error")?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "Could not read the AI response")?
    {
        if bytes.len() + chunk.len() > 128 * 1024 {
            return Err("The AI response is too large".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    let reply: Reply = serde_json::from_slice(&bytes).map_err(|_| "Invalid AI response")?;
    let notes: Notes = serde_json::from_str(&reply.message.content)
        .map_err(|_| "The model did not return valid assessment notes")?;
    Ok(notes
        .notes
        .into_iter()
        .filter(|n| facts.contains_key(&n.reference) && !n.text.trim().is_empty())
        .take(6)
        .map(|mut n| {
            n.text = n.text.chars().take(500).collect();
            n
        })
        .collect())
}

//! `/ui/*`: how the web UI looks on this device, kept here so every browser sees the same.

use axum::extract::State;
use axum::response::Response;
use kaonic_store::settings;
use serde::{Deserialize, Serialize};

use super::{Json, no_store};
use crate::app::App;
use crate::auth::{Admin, Viewer};
use crate::error::{ApiError, ApiResult};

/// The pages shown in the menu, by the UI's page ids; unset until the admin chooses.
const PAGES: &str = "ui.pages";
/// How the UI names nodes; unset means by short id.
const NODE_LABEL: &str = "ui.node_label";
const MAX_PAGES: usize = 32;
const MAX_ID: usize = 32;

#[derive(Serialize)]
struct PagesView {
    /// Null: the UI's own defaults.
    shown: Option<Vec<String>>,
}

async fn read(app: &App) -> ApiResult<PagesView> {
    let text = app.store.call(|c| settings::get(c, PAGES)).await?;
    let shown = text.map(|text| text.split(',').filter(|id| !id.is_empty()).map(str::to_owned).collect());
    Ok(PagesView { shown })
}

/// `GET /ui/pages`
pub async fn pages(State(app): State<App>, _: Viewer) -> ApiResult<Response> {
    Ok(no_store(axum::Json(read(&app).await?)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PagesBody {
    /// The page ids to show; null goes back to the UI's defaults.
    shown: Option<Vec<String>>,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ID && id.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// `PUT /ui/pages`
pub async fn set_pages(State(app): State<App>, _: Admin, Json(body): Json<PagesBody>) -> ApiResult<Response> {
    match body.shown {
        Some(shown) => {
            if shown.len() > MAX_PAGES || !shown.iter().all(|id| valid_id(id)) {
                return Err(ApiError::field("shown", "Use page ids of lowercase letters, digits and dashes."));
            }
            let mut ids: Vec<String> = Vec::new();
            for id in shown {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
            let text = ids.join(",");
            app.store.call(move |c| settings::set(c, PAGES, &text)).await?;
        }
        None => {
            app.store.call(|c| settings::delete(c, PAGES)).await?;
        }
    }
    Ok(no_store(axum::Json(read(&app).await?)))
}

/// What the UI shows as a node's name. Display only: the API always takes full ids.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum NodeLabel {
    /// The short identity hash.
    #[default]
    Id,
    /// The short serial number, where it is known.
    Serial,
}

impl NodeLabel {
    fn saved(text: Option<&str>) -> Self {
        if text == Some("serial") { Self::Serial } else { Self::Id }
    }

    fn text(self) -> &'static str {
        match self {
            Self::Id => "id",
            Self::Serial => "serial",
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeLabelBody {
    label: NodeLabel,
}

/// `GET /ui/node-label`
pub async fn node_label(State(app): State<App>, _: Viewer) -> ApiResult<Response> {
    let text = app.store.call(|c| settings::get(c, NODE_LABEL)).await?;
    Ok(no_store(axum::Json(NodeLabelBody { label: NodeLabel::saved(text.as_deref()) })))
}

/// `PUT /ui/node-label`
pub async fn set_node_label(State(app): State<App>, _: Admin, Json(body): Json<NodeLabelBody>) -> ApiResult<Response> {
    let label = body.label;
    app.store.call(move |c| settings::set(c, NODE_LABEL, label.text())).await?;
    Ok(no_store(axum::Json(NodeLabelBody { label })))
}

#[cfg(test)]
mod tests {
    use super::{NodeLabel, valid_id};

    #[test]
    fn nodes_are_named_by_id_unless_chosen_otherwise() {
        assert_eq!(NodeLabel::saved(None), NodeLabel::Id);
        assert_eq!(NodeLabel::saved(Some("other")), NodeLabel::Id);
        for label in [NodeLabel::Id, NodeLabel::Serial] {
            assert_eq!(NodeLabel::saved(Some(label.text())), label);
        }
    }

    #[test]
    fn page_ids_are_plain() {
        assert!(valid_id("talk") && valid_id("vpn") && valid_id("mesh-chat"));
        assert!(!valid_id("") && !valid_id("Talk") && !valid_id("a,b") && !valid_id(&"x".repeat(33)));
    }
}

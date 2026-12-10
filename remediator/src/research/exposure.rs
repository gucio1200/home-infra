use std::collections::BTreeMap;

use anyhow::{Context as _, Result};
use k8s_openapi::api::core::v1::Service;
use k8s_openapi::api::networking::v1::Ingress;
use kube::api::{Api, ApiResource, DynamicObject, GroupVersionKind, ListParams};
use serde::Deserialize;

use super::optional;
use crate::context::Context;

#[derive(Default)]
pub struct Neighbourhood {
    pub services: Vec<Service>,
    pub routes: Vec<DynamicObject>,
    pub ingresses: Vec<Ingress>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct RouteSpec {
    parent_refs: Vec<Reference>,
    rules: Vec<RouteRule>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct RouteRule {
    backend_refs: Vec<Reference>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Reference {
    group: Option<String>,
    kind: Option<String>,
    namespace: Option<String>,
    name: String,
}

fn http_routes() -> ApiResource {
    ApiResource::from_gvk_with_plural(&GroupVersionKind::gvk("gateway.networking.k8s.io", "v1", "HTTPRoute"), "httproutes")
}

pub async fn neighbourhood(ctx: &Context, namespace: &str) -> Result<Neighbourhood> {
    let everything = ListParams::default();
    let services = Api::<Service>::namespaced(ctx.client.clone(), namespace).list(&everything).await.map(|list| list.items);
    let routes = Api::<DynamicObject>::namespaced_with(ctx.client.clone(), namespace, &http_routes()).list(&everything).await.map(|list| list.items);
    let ingresses = Api::<Ingress>::namespaced(ctx.client.clone(), namespace).list(&everything).await.map(|list| list.items);
    Ok(Neighbourhood {
        services: optional(services).with_context(|| format!("list Services in {namespace}"))?,
        routes: optional(routes).with_context(|| format!("list HTTPRoutes in {namespace}"))?,
        ingresses: optional(ingresses).with_context(|| format!("list Ingresses in {namespace}"))?,
    })
}

pub fn describe(namespace: &str, pod_labels: &BTreeMap<String, String>, around: &Neighbourhood) -> Vec<String> {
    let selected: Vec<&Service> = around.services.iter().filter(|service| selects(service, pod_labels)).collect();
    let names: Vec<String> = selected.iter().filter_map(|service| service.metadata.name.clone()).collect();
    let mut found: Vec<String> = selected.iter().map(|service| service_line(namespace, service)).collect();
    found.extend(around.routes.iter().filter(|route| route_reaches(route, namespace, &names)).map(|route| route_line(namespace, route)));
    found.extend(around.ingresses.iter().filter(|ingress| ingress_reaches(ingress, &names)).map(|ingress| ingress_line(namespace, ingress)));
    found
}

fn selects(service: &Service, pod_labels: &BTreeMap<String, String>) -> bool {
    let selector = service.spec.as_ref().and_then(|spec| spec.selector.as_ref());
    selector.is_some_and(|selector| !selector.is_empty() && selector.iter().all(|(key, value)| pod_labels.get(key) == Some(value)))
}

fn service_line(namespace: &str, service: &Service) -> String {
    let spec = service.spec.as_ref();
    let headless = spec.and_then(|spec| spec.cluster_ip.as_deref()) == Some("None");
    let kind = match spec.and_then(|spec| spec.type_.clone()) {
        _ if headless => "headless".to_string(),
        Some(kind) => kind,
        None => "ClusterIP".to_string(),
    };
    format!("Service {namespace}/{} ({kind})", service.metadata.name.as_deref().unwrap_or_default())
}

fn route_spec(route: &DynamicObject) -> RouteSpec {
    route.data.get("spec").cloned().and_then(|spec| serde_json::from_value(spec).ok()).unwrap_or_default()
}

fn route_reaches(route: &DynamicObject, namespace: &str, services: &[String]) -> bool {
    route_spec(route).rules.iter().flat_map(|rule| rule.backend_refs.iter()).any(|backend| {
        backend.kind.as_deref().unwrap_or("Service") == "Service"
            && backend.group.as_deref().unwrap_or_default().is_empty()
            && backend.namespace.as_deref().unwrap_or(namespace) == namespace
            && services.contains(&backend.name)
    })
}

fn route_line(namespace: &str, route: &DynamicObject) -> String {
    let name = route.metadata.name.as_deref().unwrap_or_default();
    let parents: Vec<String> = route_spec(route)
        .parent_refs
        .iter()
        .map(|parent| match &parent.namespace {
            Some(scope) => format!("{scope}/{}", parent.name),
            None => parent.name.clone(),
        })
        .collect();
    if parents.is_empty() { format!("HTTPRoute {namespace}/{name}") } else { format!("HTTPRoute {namespace}/{name} via {}", parents.join(", ")) }
}

fn ingress_reaches(ingress: &Ingress, services: &[String]) -> bool {
    let Some(spec) = ingress.spec.as_ref() else {
        return false;
    };
    let paths = spec.rules.iter().flatten().filter_map(|rule| rule.http.as_ref()).flat_map(|http| http.paths.iter().map(|path| &path.backend));
    spec.default_backend.iter().chain(paths).filter_map(|backend| backend.service.as_ref()).any(|service| services.contains(&service.name))
}

fn ingress_line(namespace: &str, ingress: &Ingress) -> String {
    let name = ingress.metadata.name.as_deref().unwrap_or_default();
    match ingress.spec.as_ref().and_then(|spec| spec.ingress_class_name.as_deref()) {
        Some(class) => format!("Ingress {namespace}/{name} (class {class})"),
        None => format!("Ingress {namespace}/{name}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn service(name: &str, selector: serde_json::Value, kind: Option<&str>, cluster_ip: Option<&str>) -> Service {
        serde_json::from_value(json!({
            "metadata": {"name": name, "namespace": "media"},
            "spec": {"selector": selector, "type": kind, "clusterIP": cluster_ip, "ports": [{"port": 80}]}
        }))
        .unwrap()
    }

    fn route(name: &str, backend: serde_json::Value) -> DynamicObject {
        serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": {"name": name, "namespace": "media"},
            "spec": {
                "parentRefs": [{"name": "envoy-external", "namespace": "network", "sectionName": "https"}, {"name": "envoy-internal"}],
                "rules": [{"matches": [{"path": {"type": "PathPrefix", "value": "/"}}], "backendRefs": [backend]}]
            }
        }))
        .unwrap()
    }

    fn ingress(name: &str, backend: &str) -> Ingress {
        serde_json::from_value(json!({
            "metadata": {"name": name, "namespace": "media"},
            "spec": {
                "ingressClassName": "nginx",
                "rules": [{"http": {"paths": [{"path": "/", "pathType": "Prefix", "backend": {"service": {"name": backend, "port": {"number": 80}}}}]}}]
            }
        }))
        .unwrap()
    }

    #[test]
    fn finds_services_routes_and_ingresses_of_the_pods() {
        let labels: BTreeMap<String, String> = [("app.kubernetes.io/name", "sonarr"), ("app.kubernetes.io/instance", "sonarr")].into_iter().map(|(key, value)| (key.into(), value.into())).collect();
        let around = Neighbourhood {
            services: vec![
                service("sonarr", json!({"app.kubernetes.io/name": "sonarr"}), None, None),
                service("sonarr-lb", json!({"app.kubernetes.io/name": "sonarr", "app.kubernetes.io/instance": "sonarr"}), Some("LoadBalancer"), None),
                service("sonarr-headless", json!({"app.kubernetes.io/name": "sonarr"}), Some("ClusterIP"), Some("None")),
                service("radarr", json!({"app.kubernetes.io/name": "radarr"}), Some("NodePort"), None),
                service("external", serde_json::Value::Null, Some("ExternalName"), None),
            ],
            routes: vec![
                route("sonarr", json!({"name": "sonarr", "port": 80})),
                route("radarr", json!({"name": "radarr", "port": 80})),
                route("elsewhere", json!({"name": "sonarr", "namespace": "other", "port": 80})),
                route("mirror", json!({"group": "example.io", "kind": "Bucket", "name": "sonarr"})),
            ],
            ingresses: vec![ingress("sonarr", "sonarr-lb"), ingress("radarr", "radarr")],
        };
        assert_eq!(
            describe("media", &labels, &around),
            vec![
                "Service media/sonarr (ClusterIP)",
                "Service media/sonarr-lb (LoadBalancer)",
                "Service media/sonarr-headless (headless)",
                "HTTPRoute media/sonarr via network/envoy-external, envoy-internal",
                "Ingress media/sonarr (class nginx)",
            ]
        );
    }

    #[test]
    fn nothing_selects_unlabelled_pods() {
        let around = Neighbourhood { services: vec![service("sonarr", json!({"app": "sonarr"}), None, None)], ..Neighbourhood::default() };
        assert!(describe("media", &BTreeMap::new(), &around).is_empty());
    }
}

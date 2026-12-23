terraform {
  required_version = ">= 1.11, < 2"
  required_providers {
    keycloak = {
      source  = "keycloak/keycloak"
      version = "5.12.0"
    }
  }
}

variable "port" {
  type = number
  validation {
    condition     = var.port > 1023 && var.port <= 65535 && floor(var.port) == var.port
    error_message = "Expected an unprivileged loopback port."
  }
}

variable "bad_grant" {
  type    = bool
  default = false
}

provider "keycloak" {
  client_id = "admin-cli"
  username  = "rehearsal"
  url       = "http://127.0.0.1:${var.port}"
}

resource "keycloak_realm" "tickets" {
  realm                 = "tickets"
  enabled               = true
  access_token_lifespan = "2m"
  ssl_required          = "none"
}

locals {
  realm = keycloak_realm.tickets.id
  grants = merge({
    viewer_read    = ["viewer", "read"]
    operator_read  = ["operator", "read"]
    operator_close = ["operator", "close"]
    }, var.bad_grant ? {
    viewer_close = ["viewer", "close"]
  } : {})
}

resource "keycloak_openid_client" "api" {
  realm_id    = local.realm
  client_id   = "ticket-api"
  access_type = "BEARER-ONLY"
}

resource "keycloak_role" "permission" {
  for_each  = toset(["read", "close"])
  realm_id  = local.realm
  client_id = keycloak_openid_client.api.id
  name      = each.key
}

resource "keycloak_openid_client" "caller" {
  for_each                     = toset(["viewer", "operator"])
  realm_id                     = local.realm
  client_id                    = each.key
  access_type                  = "CONFIDENTIAL"
  service_accounts_enabled     = true
  standard_flow_enabled        = false
  direct_access_grants_enabled = false
  full_scope_allowed           = false
}

resource "keycloak_openid_client_service_account_role" "grant" {
  for_each                = local.grants
  realm_id                = local.realm
  service_account_user_id = keycloak_openid_client.caller[each.value[0]].service_account_user_id
  client_id               = keycloak_openid_client.api.id
  role                    = keycloak_role.permission[each.value[1]].name
}

resource "keycloak_generic_role_mapper" "scope" {
  for_each  = local.grants
  realm_id  = local.realm
  client_id = keycloak_openid_client.caller[each.value[0]].id
  role_id   = keycloak_role.permission[each.value[1]].id
}

resource "keycloak_openid_client_scope" "audience" {
  for_each = toset(["ticket-api", "audit"])
  realm_id = local.realm
  name     = each.key
}

resource "keycloak_openid_audience_protocol_mapper" "audience" {
  for_each                 = keycloak_openid_client_scope.audience
  realm_id                 = local.realm
  client_scope_id          = each.value.id
  name                     = each.key
  included_custom_audience = each.key
  add_to_id_token          = false
}

resource "keycloak_client_scope_assignments" "caller" {
  for_each        = keycloak_openid_client.caller
  realm_id        = local.realm
  client_id       = each.value.id
  default_scopes  = ["basic"]
  optional_scopes = each.key == "viewer" ? [keycloak_openid_client_scope.audience["ticket-api"].name, keycloak_openid_client_scope.audience["audit"].name] : [keycloak_openid_client_scope.audience["ticket-api"].name]
}

resource "keycloak_openid_user_client_role_protocol_mapper" "roles" {
  for_each                    = keycloak_openid_client.caller
  realm_id                    = local.realm
  client_id                   = each.value.id
  name                        = "api-roles"
  client_id_for_role_mappings = keycloak_openid_client.api.client_id
  claim_name                  = "resource_access.ticket-api.roles"
  multivalued                 = true
  add_to_id_token             = false
  add_to_userinfo             = false
}

output "clients" {
  sensitive = true
  value     = { for name, client in keycloak_openid_client.caller : name => client.client_secret }
}

output "operator_id" {
  value = keycloak_openid_client.caller["operator"].service_account_user_id
}

output "api_id" {
  value = keycloak_openid_client.api.id
}

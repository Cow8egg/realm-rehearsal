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

# Each fault is an ordinary, valid declaration. Terraform applies it and then plans clean.
variable "fault" {
  type    = string
  default = "none"
  validation {
    condition     = contains(["none", "direct", "default-role", "composite", "group", "full-scope"], var.fault)
    error_message = "Unknown fault."
  }
}

variable "user_password" {
  type      = string
  sensitive = true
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

# A second tenant on the same server. It reuses the client, audience and role names.
resource "keycloak_realm" "partner" {
  realm                 = "partner"
  enabled               = true
  access_token_lifespan = "2m"
  ssl_required          = "none"
}

locals {
  realm       = keycloak_realm.tickets.id
  permissions = ["read", "comment", "close", "reopen", "delete", "export"]
  grants = merge({
    viewer_read    = ["viewer", "read"]
    operator_read  = ["operator", "read"]
    operator_close = ["operator", "close"]
    }, var.fault == "direct" ? {
    viewer_close = ["viewer", "close"]
  } : {})
  # Clients people sign in through. Scope limits what a token from that client can carry.
  frontends = {
    portal = local.permissions
    kiosk  = ["read"]
  }
  clients = merge(keycloak_openid_client.caller, keycloak_openid_client.frontend)
}

resource "keycloak_openid_client" "api" {
  realm_id    = local.realm
  client_id   = "ticket-api"
  access_type = "BEARER-ONLY"
}

resource "keycloak_role" "permission" {
  for_each  = toset(local.permissions)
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
  # Machine tokens for the write path are short. The expired-token probe waits for a real one.
  access_token_lifespan = each.key == "operator" ? "10" : null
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
  for_each        = local.clients
  realm_id        = local.realm
  client_id       = each.value.id
  default_scopes  = ["basic"]
  optional_scopes = each.key == "viewer" ? [keycloak_openid_client_scope.audience["ticket-api"].name, keycloak_openid_client_scope.audience["audit"].name] : [keycloak_openid_client_scope.audience["ticket-api"].name]
}

resource "keycloak_openid_user_client_role_protocol_mapper" "roles" {
  for_each                    = local.clients
  realm_id                    = local.realm
  client_id                   = each.value.id
  name                        = "api-roles"
  client_id_for_role_mappings = keycloak_openid_client.api.client_id
  claim_name                  = "resource_access.ticket-api.roles"
  multivalued                 = true
  add_to_id_token             = false
  add_to_userinfo             = false
}

# People: business roles are realm roles built from API permissions.
resource "keycloak_role" "viewer" {
  realm_id        = local.realm
  name            = "viewer"
  composite_roles = [keycloak_role.permission["read"].id]
}

resource "keycloak_role" "agent" {
  realm_id = local.realm
  name     = "agent"
  composite_roles = concat(
    [keycloak_role.permission["comment"].id, keycloak_role.permission["close"].id],
    var.fault == "composite" ? [keycloak_role.permission["reopen"].id] : [],
  )
}

resource "keycloak_role" "lead" {
  realm_id = local.realm
  name     = "lead"
  composite_roles = [
    keycloak_role.agent.id,
    keycloak_role.permission["reopen"].id,
    keycloak_role.permission["delete"].id,
  ]
}

resource "keycloak_role" "auditor" {
  realm_id        = local.realm
  name            = "auditor"
  composite_roles = [keycloak_role.viewer.id, keycloak_role.permission["export"].id]
}

resource "keycloak_default_roles" "everyone" {
  realm_id = local.realm
  default_roles = concat(
    ["offline_access", "uma_authorization", "account/view-profile", "account/manage-account"],
    var.fault == "default-role" ? ["${keycloak_openid_client.api.client_id}/${keycloak_role.permission["export"].name}"] : [],
  )
}

# Subgroups inherit every role of their parent.
resource "keycloak_group" "support" {
  realm_id = local.realm
  name     = "support"
}

resource "keycloak_group" "team" {
  for_each  = toset(["agents", "leads"])
  realm_id  = local.realm
  parent_id = keycloak_group.support.id
  name      = each.key
}

resource "keycloak_group_roles" "support" {
  realm_id = local.realm
  group_id = keycloak_group.support.id
  role_ids = concat(
    [keycloak_role.viewer.id],
    var.fault == "group" ? [keycloak_role.permission["delete"].id] : [],
  )
}

resource "keycloak_group_roles" "team" {
  for_each = { agents = keycloak_role.agent.id, leads = keycloak_role.lead.id }
  realm_id = local.realm
  group_id = keycloak_group.team[each.key].id
  role_ids = [each.value]
}

resource "keycloak_user" "person" {
  for_each       = toset(["newcomer", "agent", "lead", "auditor"])
  realm_id       = local.realm
  username       = each.key
  email          = "${each.key}@example.test"
  email_verified = true
  first_name     = each.key
  last_name      = "Example"
  initial_password {
    value = var.user_password
  }
  depends_on = [keycloak_default_roles.everyone]
}

resource "keycloak_user_groups" "team" {
  for_each  = { agent = "agents", lead = "leads" }
  realm_id  = local.realm
  user_id   = keycloak_user.person[each.key].id
  group_ids = [keycloak_group.team[each.value].id]
}

resource "keycloak_user_roles" "auditor" {
  realm_id   = local.realm
  user_id    = keycloak_user.person["auditor"].id
  role_ids   = [keycloak_role.auditor.id]
  exhaustive = false
}

# The lab has no browser, so its people use the password grant.
resource "keycloak_openid_client" "frontend" {
  for_each                     = local.frontends
  realm_id                     = local.realm
  client_id                    = each.key
  access_type                  = "CONFIDENTIAL"
  standard_flow_enabled        = false
  direct_access_grants_enabled = true
  full_scope_allowed           = each.key == "kiosk" && var.fault == "full-scope"
}

resource "keycloak_generic_role_mapper" "frontend" {
  for_each  = { for pair in flatten([for client, roles in local.frontends : [for role in roles : { client = client, role = role }]]) : "${pair.client}_${pair.role}" => pair }
  realm_id  = local.realm
  client_id = keycloak_openid_client.frontend[each.value.client].id
  role_id   = keycloak_role.permission[each.value.role].id
}

# Partner tenant: every name and permission matches, only the issuer and keys differ.
resource "keycloak_openid_client" "partner_api" {
  realm_id    = keycloak_realm.partner.id
  client_id   = "ticket-api"
  access_type = "BEARER-ONLY"
}

resource "keycloak_role" "partner_permission" {
  for_each  = toset(local.permissions)
  realm_id  = keycloak_realm.partner.id
  client_id = keycloak_openid_client.partner_api.id
  name      = each.key
}

resource "keycloak_openid_client" "partner_caller" {
  realm_id                     = keycloak_realm.partner.id
  client_id                    = "operator"
  access_type                  = "CONFIDENTIAL"
  service_accounts_enabled     = true
  standard_flow_enabled        = false
  direct_access_grants_enabled = false
}

resource "keycloak_openid_client_service_account_role" "partner_grant" {
  for_each                = keycloak_role.partner_permission
  realm_id                = keycloak_realm.partner.id
  service_account_user_id = keycloak_openid_client.partner_caller.service_account_user_id
  client_id               = keycloak_openid_client.partner_api.id
  role                    = each.value.name
}

resource "keycloak_openid_audience_protocol_mapper" "partner_audience" {
  realm_id                 = keycloak_realm.partner.id
  client_id                = keycloak_openid_client.partner_caller.id
  name                     = "ticket-api"
  included_custom_audience = "ticket-api"
  add_to_id_token          = false
}

output "clients" {
  sensitive = true
  value = merge(
    { for name, client in local.clients : name => client.client_secret },
    { partner = keycloak_openid_client.partner_caller.client_secret },
  )
}

output "operator_id" {
  value = keycloak_openid_client.caller["operator"].service_account_user_id
}

output "api_id" {
  value = keycloak_openid_client.api.id
}

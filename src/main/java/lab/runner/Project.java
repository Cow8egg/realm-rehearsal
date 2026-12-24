package lab.runner;

import java.io.IOException;
import java.nio.file.*;
import java.util.*;
import java.util.regex.Pattern;

/** The files of a generated OpenTofu project and the rule that their encryption is untouched. */
final class Project {
  static final String MANIFEST = "adopt.json";
  static final String PLAN = "adoption.tfplan";
  private static final String ENCRYPTION = "encryption.tf";
  private static final Pattern RESOURCE =
      Pattern.compile("^\\s*resource\\s+\"([^\"]+)\"\\s+\"([^\"]+)\"");
  private static final Pattern IGNORED = Pattern.compile("\\bignore_changes\\s*=\\s*all\\b");
  private static final Pattern SETTINGS =
      Pattern.compile("(?m)(^|[\\s{;\"])(encryption|backend|cloud)\"?\\s*[\"{:=]");

  private Project() {}

  static String versions() {
    return """
        # OpenTofu only. Terraform stops at the encryption block next door.
        terraform {
          required_version = ">= 1.11.0"
          required_providers {
            keycloak = {
              source  = "keycloak/keycloak"
              version = "5.12.0"
            }
          }
        }
        """;
  }

  static String provider(Adoption adoption) {
    return """
        # The access token comes from KEYCLOAK_ACCESS_TOKEN. ./lab tofu sets it for each run.
        provider "keycloak" {
          url              = %s
          realm            = %s
          keycloak_version = %s
        }
        """
        .formatted(
            Hcl.quote(adoption.keycloak()),
            Hcl.quote(adoption.credential().realm()),
            Hcl.quote(adoption.version()));
  }

  static String encryption(Adoption adoption) {
    var google = adoption.google();
    String provider = google == null ? "pbkdf2" : "gcp_kms";
    String settings =
        google == null
            ? "      passphrase = var.state_passphrase\n"
            : """
                  kms_encryption_key = %s
                  key_length         = 32
            """
                .formatted(Hcl.quote(google.keyId()));
    String backend =
        google == null
            ? "  backend \"local\" {}\n"
            : """
              backend "gcs" {
                bucket = %s
                prefix = %s
              }
            """
                .formatted(Hcl.quote(google.bucket()), Hcl.quote(google.prefix()));
    return """
        # Generated. ./lab tofu refuses to run if this file differs from adopt.json.
        # There is no fallback, so an unencrypted state or plan can be neither written nor read.
        terraform {
          encryption {
            key_provider "%s" "main" {
        %s    }
            method "aes_gcm" "main" {
              keys = key_provider.%s.main
            }
            state {
              method   = method.aes_gcm.main
              enforced = true
            }
            plan {
              method   = method.aes_gcm.main
              enforced = true
            }
          }
        %s}
        """
            .formatted(provider, settings, provider, backend)
        + (google == null
            ? """

              variable "state_passphrase" {
                type      = string
                sensitive = true
              }
              """
            : "");
  }

  static String bootstrap(Adoption.Google google) {
    var people = new StringJoiner(", ");
    google.people().forEach(person -> people.add(Hcl.quote("user:" + person)));
    return """
        # Run this once, by hand, before the first ./lab tofu. Nothing applies it for you.
        # Its own state holds names and no secrets.
        terraform {
          required_version = ">= 1.11.0"
          required_providers {
            google = {
              source  = "hashicorp/google"
              version = "~> 8.12"
            }
          }
        }

        provider "google" {
          project = %1$s
        }

        locals {
          # These people can decrypt the state. So can anyone who inherits use of the key from
          # the project, folder or organization, or who may change its access list.
          people = toset([%2$s])
        }

        resource "google_project_service" "api" {
          for_each           = toset(["cloudkms.googleapis.com", "storage.googleapis.com"])
          service            = each.key
          disable_on_destroy = false
        }

        resource "google_kms_key_ring" "state" {
          name       = %3$s
          location   = %4$s
          depends_on = [google_project_service.api]
        }

        # Rotation creates a new version. Old versions stay, so old states remain readable.
        resource "google_kms_crypto_key" "state" {
          name            = %5$s
          key_ring        = google_kms_key_ring.state.id
          rotation_period = "7776000s"
          lifecycle {
            prevent_destroy = true
          }
        }

        # Authoritative for this role on this key: anyone else is removed from it.
        resource "google_kms_crypto_key_iam_binding" "people" {
          crypto_key_id = google_kms_crypto_key.state.id
          role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
          members       = local.people
        }

        resource "google_storage_bucket" "state" {
          name                        = %6$s
          location                    = %4$s
          uniform_bucket_level_access = true
          public_access_prevention    = "enforced"
          force_destroy               = false
          versioning {
            enabled = true
          }
          depends_on = [google_project_service.api]
          lifecycle {
            prevent_destroy = true
          }
        }

        resource "google_storage_bucket_iam_binding" "people" {
          bucket  = google_storage_bucket.state.name
          role    = "roles/storage.objectAdmin"
          members = local.people
        }
        """
        .formatted(
            Hcl.quote(google.project()),
            people,
            Hcl.quote(google.keyRing()),
            Hcl.quote(google.location()),
            Hcl.quote(google.key()),
            Hcl.quote(google.bucket()));
  }

  /** Refuses a project whose encryption was removed, altered or overridden elsewhere. */
  static void check(Path directory, Adoption adoption, Map<String, String> environment)
      throws IOException {
    for (var name : environment.keySet()) {
      if (name.equals("TF_ENCRYPTION") || name.startsWith("TF_CLI_ARGS"))
        throw Problem.input(name + " is set. It could override the encryption, so unset it");
    }
    var file = directory.resolve(ENCRYPTION);
    if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)
        || !Files.readString(file).equals(encryption(adoption)))
      throw Problem.input(
          "The encryption settings in " + file + " are missing or altered. Nothing was run");
    try (var files = Files.list(directory)) {
      for (var each : files.toList()) {
        String name = each.getFileName().toString();
        if (name.matches(".*\\.(tofu|tofu\\.json|tf\\.json)|(.*_)?override\\.tf"))
          throw Problem.input(name + " could override generated settings. Nothing was run");
        if (name.matches(".*\\.tfvars(\\.json)?"))
          throw Problem.input(name + " could hold secrets in plain text. Use TF_VAR_ variables");
        if (name.endsWith(".tf")
            && !name.equals(ENCRYPTION)
            && SETTINGS.matcher(withoutStrings(Files.readString(each))).find())
          throw Problem.input(name + " contains an encryption or backend block. Nothing was run");
      }
    }
  }

  /** Addresses of objects whose code OpenTofu ignores, so that no edit seems to have worked. */
  static SortedSet<String> untouchable(Path directory) throws IOException {
    var found = new TreeSet<String>();
    try (var files = Files.list(directory)) {
      for (var file : files.filter(each -> each.toString().endsWith(".tf")).toList()) {
        String address = null;
        for (var line : Files.readAllLines(file)) {
          var head = RESOURCE.matcher(line);
          if (head.find()) address = head.group(1) + "." + head.group(2);
          if (address != null && IGNORED.matcher(withoutStrings(line)).find()) found.add(address);
        }
      }
    }
    return found;
  }

  // Descriptions may use these words. Labels such as backend "local" keep their opening quote.
  static String withoutStrings(String code) {
    var rest = new StringBuilder();
    for (int i = 0; i < code.length(); i++) {
      rest.append(code.charAt(i));
      if (code.charAt(i) != '"') continue;
      int end = i + 1;
      while (end < code.length() && code.charAt(end) != '"' && code.charAt(end) != '\n')
        end += code.startsWith("\\", end) && !code.startsWith("\n", end + 1) ? 2 : 1;
      if (end < code.length() && code.charAt(end) == '"') {
        rest.append('"');
        i = end;
      }
    }
    return rest.toString().replaceAll("(?m)#.*$", "");
  }

  /** A last look at what OpenTofu wrote. Encrypted files carry this key and no resources. */
  static void checkEncrypted(Path file) throws IOException {
    if (!Files.exists(file)) return;
    byte[] bytes = Files.readAllBytes(file);
    String text = new String(bytes, java.nio.charset.StandardCharsets.UTF_8);
    if (!text.contains("\"encrypted_data\"") || text.contains("\"resources\"")) {
      Files.delete(file);
      throw new Problem(
          Problem.OPERATIONAL, file.getFileName() + " was not encrypted and has been deleted");
    }
  }
}

=============================
python-rasenmaeher-api
=============================

python-rasenmaeher-api


Configuration
-------------

This application can be configured with environment variables. Below is a example list of available variables.
You can find all available variables here https://github.com/pvarki/python-rasenmaeher-api/blob/main/src/rasenmaeher_api/rmsettings.py.


.. list-table:: Container Variables
   :widths: 30 30 50
   :header-rows: 1

   * - ENV VAR
     - Default value
     - Info / Usage
   * - RM_PORT
     - 8000
     - Docker API listen port
   * - RM_WORKERS_COUNT
     - 2
     - Number of uvicorn workers
   * - RM_RELOAD
     - False
     - Reload service on code change
   * - RM_ENVIRONMENT
     - dev
     - Run dev / prod environment
   * - RM_CFSSL_HOST
     - None
     - CFSSL host url
   * - RM_CFSSL_PORT
     - None
     - CFSSL service port
   * - RM_KEYCLOAK_SERVER_URL
     - None
     - Keycloak server url  (http://1234:8080/auth)
   * - RM_KEYCLOAK_CLIENT_ID
     - None
     - Keycloak client id
   * - RM_KEYCLOAK_REALM_NAME
     - None
     - Keycloak realm name
   * - RM_KEYCLOAK_CLIENT_SECRET
     - None
     - Keycloak secert
   * - RM_LDAP_CONN_STRING
     - None
     - LDAP conn string
   * - RM_LDAP_USERNAME
     - None
     - LDAP username
   * - RM_LDAP_CLIENT_SECRET
     - None
     - LDAP connection secret
   * - RM_SQLITE_FILEPATH_PROD
     - /opt/rasenmaher/persistent/sqlite/rm_db.sql
     - location for sqlite database file in "prod"
   * - RM_SQLITE_FILEPATH_DEV
     - /tmp/rm_db.sql
     - location for sqlite database file in "dev", local development


You can create `.env` file in the root directory and place all
environment variables here.


All environment variables should start with `RM_` prefix.

For example if you see in your "rasenmaeher_api/rmsettings.py" a variable named like
`random_parameter`, you should provide the "RM_RANDOM_PARAMETER"
variable to configure the value. This behaviour can be changed by overriding `env_prefix`
in `rasenmaeher_api.rmsettings.RMSettings.model_config`.

An example of .env file:
```bash
RM_RELOAD="True"
RM_PORT="8000"
RM_ENVIRONMENT="dev"
```

You can read more about BaseSettings class here: https://pydantic-docs.helpmanual.io/usage/settings/


Apple ACME enrollment
---------------------

The Apple profile uses ``https://<deployment-dns>/api/v1/acme/directory``,
with the hostname from the existing deployment manifest. Serve the directory
with a publicly trusted HTTPS certificate. Invite enrollment accepts ``"acme": true``
with an OpenDefence callsign and no CSR. Every enrollment request accepts a
callsign of 3–30 ASCII letters, digits, underscores or dashes in any letter
case. It must start and end with a letter or digit. The issued
certificate keeps the letter case of the request. After operator approval,
``GET /api/v1/enrollment/status`` reports state ``3`` (awaiting ACME issuance).
Use the enrollment JWT to download the Apple configuration profile at
``GET /api/v1/enrollment/acme-profile``. Approval allows profile downloads
and certificate issuance for one hour. The enrollment status and admin
enrollment list include ``acme_authorization_expires_at`` while the device
is awaiting issuance, including after the deadline has passed.

After expiry, an administrator can use ``POST /api/v1/enrollment/accept``
with the same callsign and its current ``approvecode`` to start another hour.
The profile and callsign stay the same. If the device already opened an order,
retry with the same ACME account and, if already submitted, the same CSR.

Apple Managed Device Attestation is optional. The default profile requests a
hardware-bound P-256 key and allows iOS devices that support ACME to enroll
without attestation. Keep the profile private. Anyone who obtains an unclaimed
profile during the approval window can claim the callsign and submit their own key.

Set ``RM_ACME_REQUIRE_APPLE_ATTESTATION=true`` to require attestation for new
orders. RMAPI then verifies the Apple Enterprise Attestation certificate chain,
the challenge freshness code, and that the CSR uses the attested key. Each
order keeps its policy through retries and re-approval. In both modes, RMAPI
checks the CSR before signing and uses the existing user revocation flow.

To find P-256 keys, filter the warning or audit log by ``event.action``.
``p256_acme_account_registered`` identifies the ACME account by fingerprint.
``p256_certificate_issued`` identifies the issued leaf by subject and serial
number and also covers certificates issued outside ACME.

If issuance rolls back after the signer returns a certificate, RMAPI attempts to
revoke it once the database confirms it was never saved. If the commit outcome
cannot be established, RMAPI logs the incident and retains the certificate
directory for investigation.


Recovering ACME provisioning
^^^^^^^^^^^^^^^^^^^^^^^^^^^^

After certificate issuance, the admin enrollment list at
``GET /api/v1/enrollment/list`` shows ``provisioning_status`` as ``pending``,
``failed``, or ``stale``. An administrator can call
``POST /api/v1/enrollment/{callsign}/retry-provisioning`` to resume setup
using the issued certificate. A successful retry clears the marker. If
setup still fails, the API returns ``503`` and retains the marker. Only
Keycloak and PFX setup can fail provisioning. Products are notified once
and an undelivered notification is only logged.

Provisioning and revocation commit a two-minute ownership claim before
calling Keycloak, OCSP, or products. Each request stops waiting for
backends after 90 seconds. A stopped worker or an inconclusive remote
response leaves the claim in place until it expires. A concurrent operation
fails promptly while the claim is active. Revoking the identity clears the provisioning marker and further
provisioning retries return ``404``.

Keycloak reconciliation uses the issued user's UUID email and callsign
to recover existing setup.


Backend services manifest
-------------------------
Integration APIs are always https in port 4625.
Default location for the manifest is /pvarki/kraftwerk-rasenmaeher-init.json


```json
{
"dns": "sleepy-sloth.pvarki.fi",
"products": {
"tak": "tak.sleepy-sloth.pvarki.fi",
"ptt": "ptt.sleepy-sloth.pvarki.fi"
}
}
```




Api endpoints and usage
-----------------------
.. list-table:: API vimpain
   :widths: 12 8 30 50 50 80
   :header-rows: 1

   * - State
     - Method
     - URI
     - Request JSON
     - Response JSON
     - Api description                                                                              .
   * - Dummy
     - GET
     - /api/v1/enroll/status/{work_id}
     - NA
     - {'status':'None/Processing/Denied/WaitingForAcceptance/ReadyForDelivery/Delivered'}
     - Check the situation of enrollment process, None = no enrollment started, this work_id is free to use.
   * - Dummy
     - POST
     - /api/v1/enroll/init
     - {'work_id':'{work_id}'}
     - {'work_id':'{work_id}', 'id_hash':{id_string} }
     - Start service access enrollment for given {work_id}
   * - Dummy
     - GET
     - /api/v1/enroll/deliver/{id_string}
     - NA
     - {'dl_link':"{http://here.be/zip}"}
     - Deliver download link for enrollment zip
   * - Dummy
     - POST
     - /api/v1/enroll/accept
     - { 'permit_string':'{permit_string}, 'id_hash':'{id_hash}' '}
     - { 'access':'granted/denied/None', 'work_id':'{work_id}' }
     - Accept the enrollment request
   * - Testing
     - POST
     - /api/v1/product/sign_csr
     - { 'TO':'DO'}
     - { 'TO':'DO'}
     - Accept the enrollment request
   * - Testing
     - POST
     - /api/v1/enroll/accept
     - { 'permit_string':'{permit_string}, 'id_hash':'{id_hash}' '}
     - { 'access':'granted/denied/None', 'work_id':'{work_id}' }
     - Accept the enrollment request

Example usage
-------------



# REQUEST A NEW CERTIFICATE USING CSR (requires cfssl backend for the api container)

  ```curl -L -H "Content-Type: application/json" -d '{"csr": "-----BEGIN CERTIFICATE REQUEST-----\nMIIBUjCB+QIBADBqMQswCQYDVQQGEwJVUzEUMBIGA1UEChMLZXhhbXBsZS5jb20x\nFjAUBgNVBAcTDVNhbiBGcmFuY2lzY28xEzARBgNVBAgTCkNhbGlmb3JuaWExGDAW\nBgNVBAMTD3d3dy5leGFtcGxlLmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\nBK/CtZaQ4VliKE+DLIVGLwtSxJgtUKRzGvN1EwI3HRgKDQ3l3urBIzHtUcdMq6HZ\nb8jX0O9fXYUOf4XWggrLk1agLTArBgkqhkiG9w0BCQ4xHjAcMBoGA1UdEQQTMBGC\nD3d3dy5leGFtcGxlLmNvbTAKBggqhkjOPQQDAgNIADBFAiAcvfhXnsLtzep2sKSa\n36W7G9PRbHh8zVGlw3Hph8jR1QIhAKfrgplKwXcUctU5grjQ8KXkJV8RxQUo5KKs\ngFnXYtkb\n-----END CERTIFICATE REQUEST-----\n"}' 127.0.0.1:8000/api/v1/takreg | jq```

# REQUEST A NEW CERTIFICATE WITHOUT CSR (requires cfssl backend for the api container)

  ```curl  -L -H "Content-Type: application/json" -d '{ "request": {"hosts":["harjoitus1.pvarki.fi"], "names":[{"C":"FI", "ST":"Jyvaskyla", "L":"KeskiSuomi", "O":"harjoitus1.pvarki.fi"}], "CN": "harjoitus1.pvarki.fi"}, "bundle":true, "profile":"client"}' 127.0.0.1:8000/takreg | jq```

# LIST CFSSL CRL LIST

  ```curl  -L -H "Content-Type: application/json" -d '{ "request": {"hosts":["harjoitus1.pvarki.fi"], "names":[{"C":"FI", "ST":"Jyvaskyla", "L":"KeskiSuomi", "O":"harjoitus1.pvarki.fi"}], "CN": "harjoitus1.pvarki.fi"}, "bundle":true, "profile":"client"}' 127.0.0.1:8000/takreg | jq```

The cfssl used behind API listens this kind of stuff https://github.com/cloudflare/cfssl/blob/master/doc/api/endpoint_newcert.txt

# Enrollment - Enroll a new work_id

  ```curl -H "Content-Type: application/json" -d '{"work_id":"porakoira666"}' http://127.0.0.1:8000/api/v1/enrollment/init```

# Enrollment - Check the status and availability of work_id

  ```curl http://127.0.0.1:8000/api/v1/enrollment/status/koira```

# Enrollment - Request the download link using the provided work_id_hash
  ```curl http://127.0.0.1:8000/api/v1/enrollment/deliver/zxzxzxzxzxzxzxxzzx```

# Enrollment - Accept enrollment using permit_str
  ```curl -H "Content-Type: application/json" -d '{"enroll_str":"zxzxzxzxzxzxzxxzzx", "permit_str":"PaulinTaikaKaulinOnKaunis_PaulisMagicPinIsBuuutiful!11!1"}' http://127.0.0.1:8000/api/v1/enrollment/accept```

# Enrollment - Set download link for enrollment
  ```curl -H "Content-Type: application/json" -d '{"download_link":"https://kuvaton.com","enroll_str":"zxzxzxzxzxzxzxxzzx", "permit_str":"PaulinTaikaKaulinOnKaunis_PaulisMagicPinIsBuuutiful!11!1"}' http://127.0.0.1:8000/api/v1/enrollment/config/set-dl-link```

# Enrollment - Set state for enrollment
  ```curl -H "Content-Type: application/json" -d '{"state":"ReadyForDelivery","enroll_str":"zxzxzxzxzxzxzxxzzx", "permit_str":"PaulinTaikaKaulinOnKaunis_PaulisMagicPinIsBuuutiful!11!1"}' http://127.0.0.1:8000/api/v1/enrollment/config/set-state```

# Enrollment - Add new permit_str
  ```curl -H "Content-Type: application/json" -d '{"permissions_str":"all", "new_permit_hash":"too_short","permit_str":"PaulinTaikaKaulinOnKaunis_PaulisMagicPinIsBuuutiful!11!1"}' http://127.0.0.1:8000/api/v1/enrollment/config/add-manager```

Docker
------

For more controlled deployments and to get rid of "works on my computer" -syndrome, we always
make sure our software works under docker.

It's also a quick way to get started with a standard development environment.

SSH agent forwarding
^^^^^^^^^^^^^^^^^^^^

We need buildkit_::

    export DOCKER_BUILDKIT=1

.. _buildkit: https://docs.docker.com/develop/develop-images/build_enhancements/

And also the exact way for forwarding agent to running instance is different on OSX::

    export DOCKER_SSHAGENT="-v /run/host-services/ssh-auth.sock:/run/host-services/ssh-auth.sock -e SSH_AUTH_SOCK=/run/host-services/ssh-auth.sock"

and Linux::

    export DOCKER_SSHAGENT="-v $SSH_AUTH_SOCK:$SSH_AUTH_SOCK -e SSH_AUTH_SOCK"

Creating a development container
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Build image, create container and start it::

    docker build --ssh default --target devel_shell -t rasenmaeher_api:devel_shell .
    docker create --name rasenmaeher_api_devel -v `pwd`":/app" -it `echo $DOCKER_SSHAGENT` -v /var/run/docker.sock:/var/run/docker.sock  rasenmaeher_api:devel_shell
    docker start -i rasenmaeher_api_devel

pre-commit considerations
^^^^^^^^^^^^^^^^^^^^^^^^^

Hooks are executed by prek_, a drop-in pre-commit replacement that reads the same
``.pre-commit-config.yaml``. If working in Docker instead of native env you need to run the
checks in docker too::

    docker exec -i rasenmaeher_api_devel /bin/bash -c "prek install --install-hooks"
    docker exec -i rasenmaeher_api_devel /bin/bash -c "prek run --all-files"

You need to have the container running, see above. Or alternatively use the docker run syntax but using
the running container is faster::

    docker run --rm -it -v `pwd`":/app" rasenmaeher_api:devel_shell -c "prek run --all-files"

.. _prek: https://github.com/j178/prek

Test suite
^^^^^^^^^^

You can use the devel shell to run py.test when doing development, for CI use
the "tox" target in the Dockerfile::

    docker build --ssh default --target tox -t rasenmaeher_api:tox .
    docker run --rm -it --network host -v /var/run/docker.sock:/var/run/docker.sock -v `pwd`":/app" `echo $DOCKER_SSHAGENT` rasenmaeher_api:tox

NOTE: This will not work from the git submodule directory in the integration repo, docker tests
must be run from the original repo.

Production docker
^^^^^^^^^^^^^^^^^

There's a "production" target as well for running the application, remember to change that
architecture tag to arm64 if building on ARM::

    docker build --ssh default --target production -t rasenmaeher_api:amd64-latest .
    docker run --rm -it --name rasenmaeher_openapijson rasenmaeher_api:amd64-latest rasenmaeher_api openapi
    docker run -it --name rasenmaeher_api rasenmaeher_api:amd64-latest

There is also a specific target for just dumping the openapi.json::

    docker build --ssh default --target openapi -t rasenmaeher_api:amd64-openapi .
    docker run --rm -it --name rasenmaeher_openapijson rasenmaeher_api:amd64-openapi



Development
-----------

TLDR:

- change to a branch::

    git checkout -b my_branch

- install uv: https://docs.astral.sh/uv/getting-started/installation/
- Install project deps and pre-commit hooks (via prek)::

    uv sync
    source .venv/bin/activate
    prek install --install-hooks
    prek run --all-files

- Ready to go.

Remember to activate your virtualenv whenever working on the repo, this is needed
because the mypy hook uses the "system" python for now (because reasons).

Pipeline public-key for JWT verification
----------------------------------------

Pipeline can pass a public-key whose private key is used to sign JWTs to
access RM API with environment variable `$EXTERNAL_JWT_PUBKEY_B64`. The public key
should be base64-encoded to avoid issues with newlines and such when the key
is passed through the system.

Export a previously generated key to the container::

    export EXTERNAL_JWT_PUBKEY_B64=$(cat ~/p/jwt-test/public_key.pub | base64)
    rmlocal up --build

Generate a token and set it in the environment `TOKEN`. The JWT should have
the claim `anon_admin_session` set to `true`. Use the token in the API call::

    curl -X POST --insecure https://localmaeher.dev.pvarki.fi:4439/\
    api/v1/token/code/generate -H 'Content-type: application/json' \
    -H "Authorization: Bearer $TOKEN" \
    -d '{"claims": {"anon_admin_session": true}}'

Versioning
----------

Versioning is handled with bump-my-version_. To increment, use ``bump-my-version bump <patch/minor/major>``.

You can use ``bump-my-version show-bump`` to see how each option would affect the version.

.. _bump-my-version: https://github.com/callowayproject/bump-my-version

TAK federation orchestration
----------------------------

Federation orchestration is specified only for TAK Servers because there
is urgent need for it and this compose based deployment is being deprecated.
A generic federation orchestration system will be specified for https://github.com/opendefence/core

A service whose JWT signing public key RMAPI trusts can call:

* ``POST /api/v1/federation/tak/trust``
* ``POST /api/v1/federation/tak/outgoing``

Both require ``Authorization: Bearer <JWT>`` and a ``remote_base`` containing the
peer's full DNS hostname with an optional HTTPS port (``:4439`` for development).
Trust also accepts ``direction`` with the exact values ``INBOUND``, ``OUTBOUND``,
and ``BOTH`` (the default). Outgoing accepts only ``remote_base``. Schemes,
paths, credentials, IP literals, ``tak.`` prefixes, unknown fields and
self-federation are rejected. Hostnames are lowercased and port 443 is omitted.
The first label must fit TAK's 30-character display-name limit. Cross-domain
peers are allowed.

Both deployments must trust the other's CA. Direction describes traffic for the
local TAK ``default`` group.

* For data from A to B, call trust on A with B as ``remote_base`` and
  ``direction: OUTBOUND``. Call trust on B with A as ``remote_base`` and
  ``direction: INBOUND``.
* For data in both directions, call trust on both deployments with the other as
  ``remote_base`` and ``direction: BOTH``.

Wait for both trust calls to succeed before calling outgoing on **exactly one**
deployment. Either deployment may dial.

Use multikeyjwt 1.8 or later to issue a fresh token for each request::

    from uuid import uuid4
    from multikeyjwt import Issuer

    body = {"remote_base": "fast-flounder.solution.dev.pvarki.fi", "direction": "OUTBOUND"}
    token = Issuer.singleton().issue(
        {
            "iss": "federation-orchestrator",
            "sub": "federation-orchestrator",
            "aud": "rasenmaeher:tak-federation:localmaeher.dev.pvarki.fi",
            "nonce": str(uuid4()),
            "federation_action": "trust",
            "federation_direction": body["direction"],
            "remote_base": body["remote_base"],
        },
        lifetime=60,
    )

The signing key belongs to the external service. Provision only its PEM public
key through ``JWT_PUBKEY_PATH`` or ``EXTERNAL_JWT_PUBKEY_B64`` (Compose maps
``RMAPI_EXTERNAL_JWT_PUBKEY_B64``). Restart workers after key changes; removing
the environment variable alone does not remove a previously persisted
``external.pub``. Issuer and subject are attribution; signing-key trust is not
bound to a particular issuer name.

The audience must be one exact string for the target deployment's manifest
``dns``; it contains no HTTPS port. Audience arrays are rejected. ``iss`` and
``sub`` must be nonempty strings. Integer ``iat``, ``nbf`` and ``exp`` are all
required, with ``iat <= nbf < exp`` and at most 300 seconds from issue to expiry.
Clocks must be synchronized; verification uses zero clock leeway. The signed
action must match the route, and the canonical signed peer must match the body,
including any nondefault HTTPS port. For trust, the signed
``federation_direction`` claim must match the effective body direction. Only an
absent claim defaults to ``BOTH``. Omit ``federation_direction`` entirely from
outgoing tokens, including when either peer has one-way trust. Browser cookies
and ordinary session tokens cannot authorize these routes.

Every nonce is a UUID, normalized before consumption in the existing database.
Replays and concurrent duplicate requests are rejected before dispatch. After
an authorized attempt, retry with a fresh token and nonce, even if the product
request failed or timed out. TAK's idempotent readbacks make the desired-state
retry safe.

RMAPI synchronously calls only manifest product ``tak`` using its product mTLS
identity, a fixed internal federation path, no redirects and a 30-second budget.
It never forwards the external JWT. Deploy takrmapi with direction support
before upgrading RMAPI. For compatibility with older deployments, use the
legacy two-way request by omitting direction in both the trust body and token.
RMAPI forwards an explicit body direction, including ``BOTH``, so those requests
require an upgraded takrmapi. Local development HTTPS uses port 4439 and the
development CA. Use a verified CA bundle when calling it.

HTTP 200 confirms a validated configuration readback, including no-ops;
``changed`` distinguishes changes from existing configuration. Trust returns the
CA fingerprint and the verified default group directions in ``INBOUND``,
``OUTBOUND`` order, including only the requested directions. Outgoing returns
the observed connection status (possibly null). Confirm delivery and persistence
across restart with live checks.

Failures use ``detail`` with ``code``, ``stage``, ``message`` and
``may_have_changed``. Statuses are 403 for JWT/replay rejection, 422 for input,
404 when TAK is absent, 409 for prerequisite/configuration conflicts, 502 for
upstream or invalid responses, 503 for unavailable local resources/lock state,
and 504 for timeouts. A timeout may follow a successful write. Verified actor,
issuer, operation, peer, nonce and result are audited. Trust audits also record
the validated body direction. The replay record includes the authorized trust
direction. Audits omit the encoded JWT.

Upgrading to multikeyjwt 1.8 also changes existing authentication: any
Authorization header takes precedence over cookies, including invalid/empty
headers. Cookie clients must omit unusable headers. Optional JWT authentication
returns ``None`` on invalid credentials; existing mTLS fallback remains usable.

Federation Hub
^^^^^^^^^^^^^^

Status: RMAPI implements these routes. The takintegration and fedhub product
operations behind them do not exist yet.

This extension federates deployments through a TAK Federation Hub instead of
direct TAK-to-TAK connections. One deployment, the hub deployment, runs the hub
as a new manifest product ``fedhub``. Every deployment, also the hub
deployment's own TAK Server, connects to the hub. The hub policy decides which
deployment sends to which. The rules above stay valid unless this section
changes them. This version supports only rules that pass all groups. Group
lists, federation settings, hop limits and missions come later.

Products and routes. The last path segment is the operation and the signed
``federation_action``. RMAPI dispatches each operation to one manifest product,
as it does now: ``<product api>/api/v1/federation/<operation>`` with the same
method and the validated body. Without a ``fedhub`` product, every hub route
returns 404 ``fedhub_not_installed``. Product errors pass through only with
these stages: ``authorize``, ``dispatch``, ``fetch_ca``, ``upload_ca``,
``groups``, ``outgoing``, ``verify``, ``validate``, ``trust``, ``policy``,
``restart``, ``state``, ``disconnect``, ``untrust`` and ``remove``.

* ``tak`` (every deployment): ``POST /api/v1/federation/tak/hub_outgoing``,
  ``GET /api/v1/federation/tak/state`` and
  ``POST /api/v1/federation/tak/hub_outgoing_remove``.
* ``fedhub`` (hub deployment only): ``POST hub_trust``, ``POST hub_restart``,
  ``PUT hub_policy``, ``GET hub_state``, ``POST hub_disconnect`` and
  ``POST hub_untrust``, all under ``/api/v1/federation/fedhub/``.

Token changes for the new operations:

* ``body_sha256`` is required. It is the lower-case hex SHA-256 of the exact
  raw request body. GET requests sign the SHA-256 of an empty body.
* ``remote_base`` is required for ``hub_trust``, ``hub_outgoing`` and
  ``hub_outgoing_remove``, and must match the body. The other new operations
  reject it. ``federation_direction`` stays specific to ``trust``.
* ``policy_version`` is required for ``hub_policy`` and must equal the body
  value.
* Only ``external.pub`` in the public key folder can sign them: the key that
  ``EXTERNAL_JWT_PUBKEY_B64`` provisions. Other trusted keys, also RMAPI's own,
  cannot. Without that file, the new routes return 503
  ``trusted_keys_unavailable``. ``trust`` and ``outgoing`` still accept every
  trusted key.
* The hub deployment may name itself as the peer: its own TAK Server joins its
  hub like every other deployment.

Send the exact bytes that you hash::

    raw = json.dumps({"remote_base": "quiet-lynx.example.org"}).encode()
    claims["body_sha256"] = hashlib.sha256(raw).hexdigest()

Common rules:

* Each write sets a desired state. A repeat with the same body changes nothing
  and returns ``changed: false``. ``hub_restart`` restarts every time.
* Each product finishes in 20 seconds plus at most 3 seconds of lock wait.
  RMAPI keeps its 30-second budget. Callers wait at least 35 seconds.
* Each product runs one federation operation at a time. takintegration uses
  its existing lock, fedhub its own.
* Errors, statuses, retries and audits follow the rules above. Audits also
  record ``body_sha256`` and ``policy_version``.
* CA fingerprints are SHA-256 in upper-case hex pairs with colons.

The hub has its own CA. fedhub creates it at first start and publishes the
certificate at ``https://<hub deployment>/ca/public/fedhub_ca.pem``. The hub CA
signs only the hub's own certificates. For federation, each deployment trusts
only the hub CA and no other deployment's CA. The hub management API is not
published; fedhub calls it with a client certificate from the hub CA.

``hub_outgoing`` (tak) takes ``{"remote_base": "<hub deployment>",
"hub_ca_fingerprint": "<fingerprint>"}``. The orchestrator reads the
fingerprint from ``hub_state``. takintegration does these steps in order:

1. Download ``https://<remote_base>/ca/public/fedhub_ca.pem``. If its SHA-256
   is not ``hub_ca_fingerprint``, return 409 ``hub_ca_mismatch`` and change
   nothing.
2. Add the hub CA to the federation truststore if it is missing.
3. Set the hub CA group to ``default`` ``BOTH``.
4. Create or keep the outgoing connection ``fedhub`` to
   ``fedhub.<remote_base>`` port 9102: protocol 2, TLS, no token, 30-second
   reconnect interval, unlimited retries, enabled.

A ``fedhub`` connection with other settings returns 409 ``outgoing_conflict``,
so a deployment connects to one hub at a time. To move it, call
``hub_outgoing_remove`` first. Step 3 must come before the first connection,
because TAK copies CA groups to the federate record only then. If ``state``
shows a hub federate without groups, ``hub_outgoing`` deletes that federate
record and lets the connection start again. The response is like
``outgoing``, with ``address``, ``port: 9102`` and ``hub_ca_fingerprint``.

``state`` (tak, no body) reads back the ``fedhub`` connection (address, port,
enabled, status, last error), the hub federate record (id is the hub server
certificate fingerprint; inbound and outbound groups,
``federatedGroupMapping``, ``fallbackWhenNoGroupMappings``, ``shareAlerts``)
and the hub CA groups. After a hub restart, TAK can show ``CONNECTED`` for
about 30 seconds. ``hub_state`` is authoritative.

``hub_trust`` (fedhub) takes ``{"remote_base": "<deployment>"}``. It downloads
the peer's ``/ca/public/intermediate_ca.pem``, as ``trust`` does, and adds it
to the hub if it is new (nickname: first label of the host name). Call it for
every deployment, also the hub deployment. The response has ``ca_fingerprint``,
``group_uid`` (``<CA subject DN>-<lower-case SHA-256 without colons>``) and
``restart_required``, which is true for a new CA.

``hub_restart`` (fedhub) takes ``{}``. It restarts the hub broker so that new
CAs take effect. **All hub connections drop** for about 30 seconds. Call it
once after a batch of ``hub_trust`` calls, and only if one returned
``restart_required``.

``hub_policy`` (fedhub, PUT) takes the full target policy::

    {
      "policy_version": 42,
      "nodes": [
        {"id": "pst", "ca_fingerprint": "<fingerprint>"},
        {"id": "1k", "ca_fingerprint": "<fingerprint>"}
      ],
      "edges": [{"from": "1k", "to": "pst", "groups": "all"}]
    }

Node ids are unique and match ``^[a-z0-9][a-z0-9-]{0,29}$``. Edges refer to
existing nodes, with no self-edges and no duplicates. ``groups`` must be
``"all"``; a list returns 422 ``groups_not_supported``. No node may use the hub
CA. A fingerprint that the hub does not trust returns 409 ``ca_not_trusted``.
fedhub translates the policy to the Federation Hub 5.9 ``v3`` format, named
``orchestrator-v<policy_version>``: one ``FederationGroup`` entity per node
(``name`` is the group uid, enabled, not interconnected) and one ``allgroups``
rule per edge. If the active policy differs, fedhub saves and activates the new
one, then deletes ``orchestrator-v*`` policies older than the previous one. It
touches no other policies. Activation takes effect in less than a second and
drops no connections. The hub refuses a deployment that is not a node. A node
without edges connects but sends and receives nothing.

``hub_state`` (fedhub, no body) returns ``policy_version`` (from the active
policy name; null for other policies), ``hub_ca_fingerprint``, ``nodes`` and
``edges`` translated back, ``known_cas`` (fingerprint, nickname,
``hub_group``; only the hub CA has ``hub_group: true``) and ``connections``.

Detach operations:

* ``hub_disconnect`` (fedhub) takes ``{"ca_fingerprint": "<fingerprint>"}``
  and drops the connections of that CA group. Other connections stay up.
* ``hub_untrust`` (fedhub) takes the same body and deletes the CA from the hub.
  **All hub connections drop**, so batch it like ``hub_restart``.
* ``hub_outgoing_remove`` (tak) takes ``{"remote_base": "<hub deployment>"}``
  and deletes the ``fedhub`` connection.

To join a deployment, read ``hub_ca_fingerprint`` once from ``hub_state``. Then:

1. ``hub_trust`` on the hub deployment, with the joining deployment as peer.
2. ``hub_restart``, only if needed. Batch several deployments.
3. ``hub_policy`` version n, with the deployment as a node and no new edges.
4. ``hub_outgoing`` on the joining deployment.
5. ``state`` until ``CONNECTED``, and ``hub_state`` until the connection is
   listed.
6. ``hub_policy`` version n+1, with the new edges.
7. ``hub_state`` and ``state`` to read back the result.

The hub deployment's own TAK Server joins with the same steps. To change the
policy, send the full new target to ``hub_policy``. A narrower policy stops new
data but does not remove data that already arrived; for example, a repeated
alert keeps repeating. To detach a deployment, send ``hub_policy`` without its
node and edges, call ``hub_disconnect``, call ``hub_outgoing_remove`` on the
deployment, and later, in a batch, call ``hub_untrust``.

``tests/data/federation/hub_fixtures.json`` has, for each operation, the exact
raw body, the token claims without time claims, ``iss``, ``sub`` and nonce, and
the response. It also has error examples and the ``v3`` translation of the
``hub_policy`` example. ``tests/federation/test_hub_fixtures.py`` checks that
the file is consistent. The orchestrator, RMAPI, takintegration and fedhub
should all test against this one file.

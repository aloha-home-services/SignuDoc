import assert from "node:assert/strict";
import { test } from "node:test";

import {
  mapSsoProfile,
  mayUsePassword,
  readPasswordSignInPolicy,
  readSsoConfig,
  toSsoOption,
} from "./sso.ts";
import {
  pickSsoRoute,
  ssoNeedsEmail,
  ssoRouteAllowsEmail,
} from "./sso-routing.ts";

const sso = {
  SSO_CLIENT_ID: "client",
  SSO_CLIENT_SECRET: "secret",
  SSO_ISSUER: "https://acme.okta.com/",
};

test("single sign-on is off unless all three settings are given", () => {
  assert.equal(readSsoConfig({}), null);
  assert.equal(readSsoConfig({ ...sso, SSO_CLIENT_SECRET: "" }), null);
  assert.equal(
    readSsoConfig({ ...sso, SSO_ISSUER: "http://acme.okta.com" }),
    null,
  );
  assert.equal(readSsoConfig({ ...sso, SSO_ISSUER: "not a url" }), null);
});

test("the issuer may be given with its discovery path or a trailing slash", () => {
  for (const issuer of [
    "https://acme.okta.com",
    "https://acme.okta.com/",
    "https://acme.okta.com/.well-known/openid-configuration",
  ]) {
    const config = readSsoConfig({ ...sso, SSO_ISSUER: issuer });

    assert.equal(config?.issuer, "https://acme.okta.com");
    assert.equal(
      config?.discoveryUrl,
      "https://acme.okta.com/.well-known/openid-configuration",
    );
  }

  assert.equal(readSsoConfig(sso)?.name, "single sign-on");
  assert.equal(readSsoConfig({ ...sso, SSO_NAME: "Okta" })?.name, "Okta");
});

test("password sign-in can only be turned off while single sign-on is set up", () => {
  assert.equal(
    readPasswordSignInPolicy({ PASSWORD_SIGN_IN: "off" }).enabled,
    true,
  );

  const policy = readPasswordSignInPolicy({
    ...sso,
    PASSWORD_SIGN_IN: "OFF",
    PASSWORD_SIGN_IN_ALLOWED_EMAILS: " Admin@Acme.com , ops@acme.com,",
  });

  assert.equal(policy.enabled, false);
  assert.deepEqual(policy.allowedEmails, ["admin@acme.com", "ops@acme.com"]);
  assert.equal(mayUsePassword(policy, "ADMIN@acme.com "), true);
  assert.equal(mayUsePassword(policy, "pat@acme.com"), false);
  assert.equal(
    mayUsePassword(readPasswordSignInPolicy(sso), "pat@acme.com"),
    true,
  );
});

const guid = "c463004f-00ef-4773-bc15-fde7bfcd8f06";
const tenantIssuer = `https://login.microsoftonline.com/${guid}/v2.0`;
const tenants = [
  "koacapital=koacapitalpartners.com=https://login.microsoftonline.com/c463004f-00ef-4773-bc15-fde7bfcd8f06/v2.0",
  " koahawaii = KoaHawaii.com =https://login.microsoftonline.com/f3c0b294-dfbb-4685-b22c-bb5d26b9ff5b/v2.0/ ",
  "premier=premhi.com=https://login.microsoftonline.com/61b33341-4853-42ba-b55e-6a859e6181b2/v2.0",
].join(";");

test("with only SSO_ISSUER set there is one provider, and every address goes to it", () => {
  const config = readSsoConfig(sso);

  assert.deepEqual(
    config?.providers.map(({ domains, providerId }) => ({
      domains,
      providerId,
    })),
    [{ domains: null, providerId: "sso" }],
  );

  const routes = toSsoOption(config!).routes;

  assert.equal(ssoNeedsEmail(routes), false);
  assert.deepEqual(pickSsoRoute(routes, ""), { providerId: "sso" });
  assert.deepEqual(pickSsoRoute(routes, "pat@anything.com"), {
    providerId: "sso",
  });
  assert.equal(ssoRouteAllowsEmail(null, "pat@anything.com"), true);
  assert.equal(ssoRouteAllowsEmail([], "pat@anything.com"), false);
});

test("SSO_TENANTS adds one provider per tenant, each with its own issuer", () => {
  const config = readSsoConfig({
    ...sso,
    SSO_DOMAINS: "@ProBuiltHawaii.com; alohahomeservices.com,",
    SSO_TENANTS: `${tenants};`,
  });

  assert.deepEqual(
    config?.providers.map(({ discoveryUrl, domains, providerId }) => ({
      discoveryUrl,
      domains,
      providerId,
    })),
    [
      {
        discoveryUrl: "https://acme.okta.com/.well-known/openid-configuration",
        domains: ["probuilthawaii.com", "alohahomeservices.com"],
        providerId: "sso",
      },
      {
        discoveryUrl:
          "https://login.microsoftonline.com/c463004f-00ef-4773-bc15-fde7bfcd8f06/v2.0/.well-known/openid-configuration",
        domains: ["koacapitalpartners.com"],
        providerId: "sso-koacapital",
      },
      {
        discoveryUrl:
          "https://login.microsoftonline.com/f3c0b294-dfbb-4685-b22c-bb5d26b9ff5b/v2.0/.well-known/openid-configuration",
        domains: ["koahawaii.com"],
        providerId: "sso-koahawaii",
      },
      {
        discoveryUrl:
          "https://login.microsoftonline.com/61b33341-4853-42ba-b55e-6a859e6181b2/v2.0/.well-known/openid-configuration",
        domains: ["premhi.com"],
        providerId: "sso-premier",
      },
    ],
  );
});

test("a broken SSO_TENANTS entry is left out, and the rest still work", () => {
  const config = readSsoConfig({
    ...sso,
    SSO_DOMAINS: "acme.com",
    SSO_TENANTS: [
      `Bad-Id=bad.com=${tenantIssuer}`,
      `nodomain==${tenantIssuer}`,
      `plain=plain.com=http://login.microsoftonline.com/${guid}/v2.0`,
      "common=common.com=https://login.microsoftonline.com/common/v2.0",
      `v1=v1.com=https://login.microsoftonline.com/${guid}`,
      "okta=okta.com=https://acme.okta.com",
      "noissuer=noissuer.com",
      "garbage",
      `half=half.com,not a domain=${tenantIssuer}`,
      `good=good.com=${tenantIssuer}`,
      `good=again.com=${tenantIssuer}`,
      `taken=Good.com=${tenantIssuer}`,
    ].join(";"),
  });

  assert.deepEqual(
    config?.providers.map(({ domains, providerId }) => ({
      domains,
      providerId,
    })),
    [
      { domains: ["acme.com"], providerId: "sso" },
      { domains: ["good.com"], providerId: "sso-good" },
    ],
  );
});

test("with SSO_TENANTS set, the main provider fails closed", () => {
  const tenant = `koa=koa.com=${tenantIssuer}`;
  const providers = (env: Record<string, string>) =>
    readSsoConfig({ ...sso, SSO_TENANTS: tenant, ...env })?.providers.map(
      ({ domains, providerId }) => ({ domains, providerId }),
    );

  // No SSO_DOMAINS: it signs in nobody, rather than any domain.
  assert.deepEqual(providers({})?.[0], { domains: [], providerId: "sso" });

  // A tenant's domain is never the main provider's too.
  assert.deepEqual(providers({ SSO_DOMAINS: "acme.com,KOA.com" }), [
    { domains: ["acme.com"], providerId: "sso" },
    { domains: ["koa.com"], providerId: "sso-koa" },
  ]);

  // A list with anything that is not a domain in it is not used at all.
  for (const SSO_DOMAINS of [
    "acme.com other.com",
    "acme.com,pat@acme.com",
    "acme",
    ",;",
  ]) {
    assert.deepEqual(
      providers({ SSO_DOMAINS })?.[0],
      { domains: [], providerId: "sso" },
      SSO_DOMAINS,
    );
  }

  const routes = toSsoOption(
    readSsoConfig({ ...sso, SSO_TENANTS: tenant })!,
  ).routes;

  assert.deepEqual(pickSsoRoute(routes, "pat@gmail.com"), {
    problem: "no_provider",
  });
  assert.deepEqual(pickSsoRoute(routes, "pat@koa.com"), {
    providerId: "sso-koa",
  });
  assert.deepEqual(
    mapSsoProfile(
      { domains: [], providerId: "sso" },
      { email: "ceo@koa.com", email_verified: true },
    ),
    { email: undefined, emailVerified: false },
  );

  // A broken SSO_DOMAINS without tenants fails closed too.
  assert.deepEqual(
    readSsoConfig({ ...sso, SSO_DOMAINS: "acme.com other.com" })?.providers[0]
      ?.domains,
    [],
  );
});

test("the typed address picks the provider", () => {
  const routes = toSsoOption(
    readSsoConfig({
      ...sso,
      SSO_DOMAINS: "probuilthawaii.com,alohahomeservices.com",
      SSO_TENANTS: tenants,
    })!,
  ).routes;

  assert.equal(ssoNeedsEmail(routes), true);
  assert.deepEqual(pickSsoRoute(routes, " Pat@PremHI.com "), {
    providerId: "sso-premier",
  });
  assert.deepEqual(pickSsoRoute(routes, "pat@koahawaii.com"), {
    providerId: "sso-koahawaii",
  });
  assert.deepEqual(pickSsoRoute(routes, "pat@alohahomeservices.com"), {
    providerId: "sso",
  });
  assert.deepEqual(pickSsoRoute(routes, ""), { problem: "no_email" });
  assert.deepEqual(pickSsoRoute(routes, "pat"), { problem: "no_email" });
  assert.deepEqual(pickSsoRoute(routes, "pat@gmail.com"), {
    problem: "no_provider",
  });
});

test("a tenant cannot sign someone in with an address in another tenant's domain", () => {
  const premier = { domains: ["premhi.com"], providerId: "sso-premier" };

  assert.deepEqual(
    mapSsoProfile(premier, { email: "pat@koahawaii.com", xms_edov: true }),
    { email: undefined, emailVerified: false },
  );
  assert.deepEqual(
    mapSsoProfile(premier, {
      email: "pat@premhi.com.evil.com",
      xms_edov: true,
    }),
    { email: undefined, emailVerified: false },
  );
  assert.deepEqual(mapSsoProfile(premier, { xms_edov: true }), {
    email: undefined,
    emailVerified: false,
  });
  assert.deepEqual(
    mapSsoProfile(premier, { email: "Pat@PremHI.com", xms_edov: true }),
    { emailVerified: true },
  );
  assert.deepEqual(mapSsoProfile(premier, { email: "pat@premhi.com" }), {
    emailVerified: false,
  });

  // The sole provider of an install without tenants keeps the old behavior.
  assert.deepEqual(
    mapSsoProfile(
      { domains: null, providerId: "sso" },
      {
        email: "pat@anything.com",
        email_verified: true,
      },
    ),
    { emailVerified: true },
  );
});

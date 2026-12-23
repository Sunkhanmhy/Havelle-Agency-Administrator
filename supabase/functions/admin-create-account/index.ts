// Supabase Edge Function: admin-create-account
// Deploy with: supabase functions deploy admin-create-account
// Requires these secrets set on the Supabase project (never sent to the browser):
//   supabase secrets set SUPABASE_URL=... SUPABASE_ANON_KEY=... SUPABASE_SERVICE_ROLE_KEY=...
//
// This is the ONLY place in the whole system that touches the service_role key.
// It creates a new auth.users row + profiles/admin_profiles/user_roles rows for a
// new administrator account. The browser never receives or holds this key.
import { createClient } from 'jsr:@supabase/supabase-js@2';

const SUPABASE_URL = Deno.env.get('SUPABASE_URL')!;
const SUPABASE_ANON_KEY = Deno.env.get('SUPABASE_ANON_KEY')!;
const SUPABASE_SERVICE_ROLE_KEY = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;
const ALLOWED_ORIGINS = new Set(
  (Deno.env.get('ADMIN_ALLOWED_ORIGINS') ?? '')
    .split(',')
    .map((origin) => origin.trim())
    .filter(Boolean),
);

const ALLOWED_ROLE_KEYS = [
  'super_admin',
  'hr',
  'customer_support',
  'marketing',
  'sales',
  'finance',
  'technical',
  'transportation',
];

function corsHeaders(origin: string | null) {
  return {
    'Access-Control-Allow-Origin': origin && ALLOWED_ORIGINS.has(origin) ? origin : '',
    'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    Vary: 'Origin',
  };
}

function json(body: unknown, status = 200, origin: string | null = null) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders(origin), 'Content-Type': 'application/json' },
  });
}

Deno.serve(async (req: Request) => {
  const origin = req.headers.get('Origin');
  if (origin && !ALLOWED_ORIGINS.has(origin)) return json({ error: 'Origin not allowed' }, 403);
  if (req.method === 'OPTIONS') return new Response(null, { headers: corsHeaders(origin) });
  if (req.method !== 'POST') return json({ error: 'Method not allowed' }, 405, origin);

  const authHeader = req.headers.get('Authorization');
  if (!authHeader) return json({ error: 'Missing Authorization header' }, 401, origin);

  let payload: {
    email?: string;
    firstName?: string;
    lastName?: string;
    phone?: string;
    department?: string;
    jobTitle?: string;
    roleKey?: string;
  };
  try {
    payload = await req.json();
  } catch {
    return json({ error: 'Invalid JSON body' }, 400, origin);
  }

  const { email, firstName, lastName, phone, department, jobTitle, roleKey } = payload;
  if (!email || !firstName || !lastName || !roleKey) {
    return json({ error: 'email, firstName, lastName and roleKey are required' }, 400, origin);
  }
  const normalizedEmail = email.trim().toLowerCase();
  if (!/^\S+@\S+\.\S+$/.test(normalizedEmail)) {
    return json({ error: 'A valid email address is required' }, 400, origin);
  }
  if (!ALLOWED_ROLE_KEYS.includes(roleKey)) {
    return json({ error: 'Invalid roleKey' }, 400, origin);
  }

  // Client scoped to the CALLER's JWT — RLS runs as them, never as the service role.
  const callerClient = createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
    global: { headers: { Authorization: authHeader } },
  });

  const { data: callerUser, error: callerErr } = await callerClient.auth.getUser();
  if (callerErr || !callerUser?.user) return json({ error: 'Invalid or expired session' }, 401, origin);

  const { data: canManageAdmins, error: permErr } = await callerClient.rpc('current_admin_has_permission', {
    perm_key: 'admins.manage',
  });
  if (permErr || !canManageAdmins) {
    return json({ error: 'You do not have permission to create administrator accounts' }, 403, origin);
  }

  if (roleKey === 'super_admin') {
    const { data: isSuper } = await callerClient.rpc('current_admin_is_super_admin');
    if (!isSuper) return json({ error: 'Only a Super Admin can create another Super Admin' }, 403, origin);
  }

  const { data: callerProfile } = await callerClient.from('profiles').select('id').maybeSingle();
  if (!callerProfile?.id) return json({ error: 'Could not verify the administrator creating this account' }, 403, origin);

  // Service-role client — ONLY used for the two privileged operations below.
  const adminClient = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY);

  const tempPassword = crypto.randomUUID().replace(/-/g, '').slice(0, 16) + 'A1!';

  const { data: created, error: createErr } = await adminClient.auth.admin.createUser({
    email: normalizedEmail,
    password: tempPassword,
    email_confirm: true,
    user_metadata: {
      account_type: 'admin',
      first_name: firstName,
      last_name: lastName,
      phone: phone ?? null,
      department: department ?? null,
      job_title: jobTitle ?? null,
      admin_role: roleKey === 'super_admin' ? 'admin' : 'staff',
      created_by: callerProfile?.id ?? null,
    },
  });

  if (createErr || !created?.user) {
    return json({ error: createErr?.message ?? 'Failed to create account' }, 400, origin);
  }

  async function rollbackCreatedUser() {
    const { error } = await adminClient.auth.admin.deleteUser(created.user.id);
    if (error) console.error('admin-create-account rollback failed:', error);
  }

  // handle_new_user() trigger has already inserted profiles + admin_profiles by now.
  const { data: newProfile, error: newProfileErr } = await adminClient
    .from('profiles')
    .select('id')
    .eq('user_id', created.user.id)
    .maybeSingle();

  if (newProfileErr || !newProfile) {
    await rollbackCreatedUser();
    return json({ error: 'Account setup failed. Please retry or contact support.' }, 500, origin);
  }

  const { data: role, error: roleError } = await adminClient.from('roles').select('id').eq('key', roleKey).maybeSingle();
  if (roleError || !role) {
    await rollbackCreatedUser();
    return json({ error: 'The selected administrator role is not available.' }, 500, origin);
  }

  const { error: assignmentError } = await adminClient
    .from('user_roles')
    .insert({ profile_id: newProfile.id, role_id: role.id, assigned_by: callerProfile.id });
  if (assignmentError) {
    await rollbackCreatedUser();
    return json({ error: 'Could not assign the administrator role. Please retry or contact support.' }, 500, origin);
  }

  // Send the new admin a password-setup link instead of returning a temporary password.
  const { error: setupEmailError } = await adminClient.auth.resetPasswordForEmail(normalizedEmail);
  if (setupEmailError) {
    await rollbackCreatedUser();
    return json({ error: 'The account setup email could not be sent. No administrator account was retained.' }, 502, origin);
  }

  const { error: auditError } = await adminClient.from('audit_logs').insert({
    admin_user_id: callerProfile.id,
    action: 'admin_created',
    resource_type: 'admin_profiles',
    resource_id: String(newProfile.id),
    description: `Created admin account for ${normalizedEmail} with role ${roleKey}`,
  });
  if (auditError) {
    await rollbackCreatedUser();
    return json({ error: 'Account auditing failed. The administrator account was rolled back; contact support.' }, 500, origin);
  }

  return json({ ok: true, profileId: newProfile.id }, 200, origin);
});

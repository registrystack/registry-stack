// Only human documentation routes move. Pin the former command and operation
// paths independently of future changes to the generated catalogues.
const moves = [
  {
    product: 'registry-booking',
    pages: [
      ['start/scheduling', 'start/booking'],
      ['tutorials/first-scheduling', 'tutorials/first-booking'],
      ['configure/scheduling', 'configure/booking'],
      ['operate/scheduling', 'operate/booking'],
      ['reference/scheduling-configuration', 'reference/booking-configuration'],
      ['reference/scheduling-task-grants', 'reference/booking-task-grants'],
      ['reference/apis/registry-scheduling', 'reference/apis/registry-booking'],
      ['security/scheduling', 'security/booking'],
    ],
    binaries: [
      ['scheduling', 'booking', [
        'serve',
      ]],
      ['schedulingctl', 'bookingctl', [
        'api',
        'apply',
        'check',
        'connection/add',
        'connection/check',
        'connection/list',
        'connection/show',
        'connection/use',
        'connection',
        'explain',
        'generate/identity-facts',
        'generate',
        'init',
        'intents',
        'package',
        'plan',
        'provision',
        'records/apply',
        'records',
        'serve',
        'status',
        'test',
      ]],
    ],
    api: ['scheduling', 'booking'],
    operations: [
      'applysourcebusy',
      'cancelappointment',
      'createappointment',
      'createhold',
      'describescheduling',
      'explainavailability',
      'getappointment',
      'gethealth',
      'getready',
      'listappointmenthistory',
      'listappointmentsbyexternalreference',
      'listlocations',
      'listofferings',
      'listoperationalappointments',
      'listresources',
      'listservices',
      'previewavailability',
      'previewsourcebusy',
      'readappointmentreceipt',
      'recordattendance',
      'releasehold',
      'rescheduleappointment',
      'searchavailability',
    ],
  },
  {
    product: 'registry-notifications',
    pages: [
      ['start/messaging', 'start/notifications'],
      ['tutorials/first-messaging', 'tutorials/first-notifications'],
      ['configure/messaging', 'configure/notifications'],
      ['operate/messaging', 'operate/notifications'],
      ['reference/messaging-configuration', 'reference/notifications-configuration'],
      ['reference/apis/registry-messaging', 'reference/apis/registry-notifications'],
      ['security/messaging', 'security/notifications'],
    ],
    binaries: [
      ['messaging', 'notifications', [
        'serve',
      ]],
      ['messagingctl', 'notificationsctl', [
        'api',
        'apply',
        'check',
        'connection/add',
        'connection/check',
        'connection/list',
        'connection/show',
        'connection/use',
        'connection',
        'generate/identity-facts',
        'generate/templates',
        'generate',
        'init',
        'messages/cancel',
        'messages/list',
        'messages/park-restored',
        'messages/retry',
        'messages/settle',
        'messages/show',
        'messages',
        'package',
        'plan',
        'preview',
        'provision',
        'retention/erase-expired',
        'retention',
        'serve',
        'status',
      ]],
    ],
    api: ['messaging', 'notifications'],
    operations: [
      'cancelmessage',
      'gethealth',
      'getmessage',
      'getready',
      'previewtemplate',
      'readmessagereceipt',
      'receiveprovidercallback',
      'receiveprovidercallbackwithtoken',
      'settlemessage',
      'submitmessage',
    ],
  },
  {
    product: 'registry-document-generation',
    pages: [
      ['start/registry-render', 'start/registry-document-generation'],
      ['tutorials/first-render-document', 'tutorials/first-document-generation'],
      ['operate/registry-render', 'operate/registry-document-generation'],
      ['reference/render-configuration', 'reference/document-generation-configuration'],
      ['reference/render-payload', 'reference/document-generation-payload'],
      ['security/render', 'security/document-generation'],
    ],
    binaries: [
      ['registry-render', 'registry-document-generation', [
        'check',
        'compile',
        'generate/identity-facts',
        'generate',
        'healthcheck',
        'init',
        'keygen',
        'package',
        'serve',
        'test-seal',
        'validate',
      ]],
    ],
    api: ['render', 'document-generation'],
    operations: [
      'health',
      'openapijson',
      'postv1renderbytype',
      'postv1sealbytype',
      'ready',
      'v1document-types',
    ],
  },
  {
    // The citizen services kept their docset product, so the product renamed in
    // the same release marks the docsets that publish the new names. The
    // gateway's command pages lead to the guide, because the registry-mcp
    // command pages stay drafts until their review.
    product: 'registry-booking',
    pages: [
      ['configure/breg-mcp', 'configure/citizen-chat-assistant'],
      ['reference/cli/breg-mcp', 'configure/citizen-chat-assistant'],
      ['reference/cli/breg-mcp/check', 'configure/citizen-chat-assistant'],
      ['reference/cli/breg-mcp/generate', 'configure/citizen-chat-assistant'],
      ['reference/cli/breg-mcp/generate/identity-facts', 'configure/citizen-chat-assistant'],
      ['reference/cli/breg-mcp/serve', 'configure/citizen-chat-assistant'],
    ],
    binaries: [
      ['breg-review', 'confirmation', [
        'check',
        'serve',
      ]],
      ['bregctl/review', 'bregctl/confirmation', [
        'check',
        'serve',
      ]],
    ],
  },
];

export function productNameRedirects(docset, internalRedirect) {
  const redirects = {};
  function move(from, to, markdown = true) {
    const target = internalRedirect('/' + to + '/');
    redirects['/' + from + '/'] = target;
    if (markdown) redirects['/' + from + '.md'] = target;
  }
  for (const { product, pages, binaries, api, operations } of moves) {
    if (!docset.products?.[product]) continue;
    for (const [from, to] of pages) move(from, to);
    for (const [from, to, commands] of binaries) {
      for (const suffix of ['', ...commands.map((command) => '/' + command)]) {
        move('reference/cli/' + from + suffix, 'reference/cli/' + to + suffix);
      }
    }
    if (!api) continue;
    // Generated OpenAPI pages have no Markdown twin.
    const [from, to] = api.map((slug) => 'reference/apis/' + slug);
    move(from, to, false);
    for (const operation of operations) {
      const replacement = operation === 'describescheduling' ? 'describebooking' : operation;
      move(from + '/operations/' + operation, to + '/operations/' + replacement, false);
    }
  }
  return redirects;
}

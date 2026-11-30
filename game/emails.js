// "Spot the red flags" email questions for Inbox Expedition. The player sees a whole email and clicks the parts
// that look suspicious. Used by game/engine.js and game/game.js; checked by test/game.test.js.
//
// Each question: { id, type: 'email', topic, q, email, spots }
//   email.name       the sender's display name (a string, or [text, spotId] if it can be clicked)
//   email.address    the sender's address, as segments
//   email.subject    the subject, as segments
//   email.body       paragraphs; each paragraph is a list of segments
//   email.attachments  optional list of [file name, spotId]
//   A segment is plain text, [text, spotId] (clickable), or [text, spotId, href] (a clickable link; hovering
//   shows href, the address it really goes to).
//   spots            { spotId: { flag: true|false, why } }: flag = a real red flag; false = a harmless part
//                    (clicking it is a mistake, and `why` explains why it's fine).
// The answer counts as right when every red flag is found with at most one mistake.
(function (root) {
  'use strict';
  const EMAILS = [
    { id: 'mail-paypal', type: 'email', topic: 'lookalike', q: 'This "PayPal" email arrived this morning. Click everything suspicious.',
      email: {
        name: 'PayPal', address: ['service@', ['paypa1-security.com', 'domain']], subject: ['Unusual sign-in to your account'],
        body: [
          ['Hi ', ['Jordan', 'name'], ','],
          ['We noticed a sign-in to your account from a new device. ', ['Your account will be permanently closed within 24 hours', 'deadline'], ' unless you confirm your identity.'],
          [['Confirm my identity', 'link', 'http://paypa1-security.com/verify']],
          ['Thanks, ', ['The PayPal Team', 'signoff']],
        ],
      },
      spots: {
        domain: { flag: true, why: '"paypa1" uses the number 1 instead of the letter l. PayPal only emails from paypal.com.' },
        deadline: { flag: true, why: 'A 24-hour threat is designed to rush you so you don\'t stop and check.' },
        link: { flag: true, why: 'The button goes to paypa1-security.com, the same fake site, and over insecure http.' },
        name: { flag: false, why: 'Using your name is normal. Scammers sometimes know it too, so it proves nothing either way.' },
        signoff: { flag: false, why: 'Anyone can type "The PayPal Team". A sign-off is neither proof nor a warning sign.' },
      } },

    { id: 'mail-helpdesk', type: 'email', topic: 'passwords', q: 'An email from "IT" says your mailbox is full. What gives it away?',
      email: {
        name: 'IT Help Desk', address: ['microsoft365.helpdesk@', ['gmail.com', 'free']], subject: [['Mailbox storage 99% full', 'subject']],
        body: [
          ['Hello,'],
          ['Your mailbox has almost run out of space and new emails will stop arriving. ', ['Reply with your username and password', 'pw'], ' and we will increase your storage today.'],
          ['You can read more about storage limits on the ', ['IT policy page', 'policy', 'https://intranet.company.example/it/storage'], '.'],
          ['IT Help Desk'],
        ],
      },
      spots: {
        free: { flag: true, why: 'Your company\'s IT team uses the company\'s own email, not a personal Gmail account.' },
        pw: { flag: true, why: 'No real help desk asks for your password by email. Tripwire marks this red.' },
        subject: { flag: false, why: 'Mailboxes really do fill up, so a storage warning on its own is normal.' },
        policy: { flag: false, why: 'This link goes to your company\'s own intranet address: hover to check. That part is fine.' },
      } },

    { id: 'mail-ceo', type: 'email', topic: 'money', q: 'Your boss emails you on a busy afternoon. Find the red flags.',
      email: {
        name: 'Mark Davis (CEO)', address: ['mark.davis.ceo@', ['outlook.com', 'free']], subject: ['Quick favor'],
        body: [
          [['Hi,', 'greet']],
          [['I\'m stuck in meetings all day and can\'t take calls.', 'unreachable'], ' I need you to ', ['buy five $100 Apple gift cards for a client', 'gift'], ' and send me photos of the codes.'],
          [['Please keep this between us', 'secret'], ' until it\'s done.'],
          ['Thanks,', ' Mark'],
          [['Sent from my iPhone', 'iphone']],
        ],
      },
      spots: {
        free: { flag: true, why: 'Your CEO would use the company\'s email, not a personal outlook.com address with "ceo" in it.' },
        unreachable: { flag: true, why: 'Being "unreachable" stops you from calling to check, which is exactly what you should do.' },
        gift: { flag: true, why: 'Businesses don\'t pay clients with gift cards. Gift-card codes are untraceable cash for scammers.' },
        secret: { flag: true, why: 'Secrecy keeps you from asking a coworker, who would spot the scam.' },
        iphone: { flag: false, why: 'Phones add this line automatically. It appears in real and fake emails alike.' },
        greet: { flag: false, why: 'A short "Hi" is normal from a busy boss. It isn\'t a warning sign on its own.' },
      } },

    { id: 'mail-supplier', type: 'email', topic: 'lookalike', q: 'A supplier you pay every month sends this. What\'s wrong?',
      email: {
        name: 'Dana Reyes', address: ['dana@', ['northwlnd-supplies.com', 'domain']], subject: [['RE: Invoice 4471', 'reply']],
        body: [
          ['Hi,'],
          ['Thanks for confirming the order. ', ['Our bank details have changed, so please send this month\'s payment to the new account below.', 'bank']],
          ['IBAN: ', ['GB82 WEST 1234 5698 7654 32', 'iban']],
          [['It\'s urgent, as we need to ship today.', 'urgent']],
          ['Dana'],
        ],
      },
      spots: {
        domain: { flag: true, why: 'The real supplier is northwind-supplies.com. Here "wind" became "wlnd": a look-alike address.' },
        bank: { flag: true, why: 'A sudden change of bank details is the #1 sign of invoice fraud. Call the supplier on a number you already have.' },
        urgent: { flag: true, why: 'Pressure to pay today leaves no time to check the new account.' },
        reply: { flag: false, why: '"RE:" is normal when you really have been emailing about this invoice. Scammers do slip into real threads, though.' },
        iban: { flag: false, why: 'The account number itself looks valid. The problem is that it changed, not the number.' },
      } },

    { id: 'mail-parcel', type: 'email', topic: 'links', q: 'You are expecting a package. Is this delivery notice real?',
      email: {
        name: 'DHL Express', address: ['noreply@', ['dhl-delivery-notice.top', 'domain']], subject: [['Delivery update', 'subject']],
        body: [
          ['Dear Customer,'],
          ['We tried to deliver your parcel today. ', ['A $1.99 redelivery fee is unpaid', 'fee'], ' and your parcel will be returned in 48 hours.'],
          [['Pay the fee now', 'link', 'https://bit.ly/dhl-fee-x7']],
          ['Tracking number: ', ['JD014600003828', 'tracking']],
        ],
      },
      spots: {
        domain: { flag: true, why: 'DHL sends from dhl.com. "dhl-delivery-notice.top" is a cheap look-alike address.' },
        fee: { flag: true, why: 'Tiny "unpaid fees" are bait to collect your card number. Real carriers don\'t ask this way.' },
        link: { flag: true, why: 'A bit.ly short link hides where it goes. Tripwire looks up the real destination before you open it.' },
        subject: { flag: false, why: 'A delivery update is an ordinary subject. Real carriers send these all the time.' },
        tracking: { flag: false, why: 'A tracking number looks official, but it is harmless text. It isn\'t a warning sign by itself.' },
      } },

    { id: 'mail-qr', type: 'email', topic: 'qr', q: 'An "IT security" email asks you to scan a code. Spot the problems.',
      email: {
        name: 'IT Security', address: ['it-security@', ['company-mfa-renewal.example', 'domain']], subject: ['Action required: multi-factor login'],
        body: [
          ['Hello,'],
          [['Your multi-factor login expires today.', 'expire'], ' Scan the code below with your phone to keep access to your email.'],
          [['[ QR code ]', 'qr']],
          ['Questions? Call the help desk at ', ['extension 4400', 'ext'], '.'],
          [['IT Security Team', 'team']],
        ],
      },
      spots: {
        domain: { flag: true, why: 'Your company\'s IT would email from the company\'s own domain, not "company-mfa-renewal.example".' },
        expire: { flag: true, why: 'Multi-factor login doesn\'t "expire today". The deadline is there to rush you.' },
        qr: { flag: true, why: 'A QR code moves you to your phone, away from your computer\'s link checks. Tripwire decodes QR codes to check them.' },
        ext: { flag: false, why: 'Calling the help desk on an extension you know is exactly the right way to check this email.' },
        team: { flag: false, why: 'A team name as a sign-off is normal, and proves nothing either way.' },
      } },

    { id: 'mail-attachment', type: 'email', topic: 'attachments', q: 'An invoice arrives with an attachment. What should worry you?',
      email: {
        name: 'Accounts Payable', address: ['ap@supplier-invoices.example'], subject: [['Invoice 8812', 'subject']],
        body: [
          ['Hello,'],
          [['Payment for last month\'s order is overdue.', 'overdue'], ' The invoice is attached. ', ['Open it in your browser and sign in to view it.', 'signin']],
          ['Regards,'],
          [['Accounts Payable', 'sig']],
        ],
        attachments: [['Invoice_8812.pdf.html', 'att']],
      },
      spots: {
        att: { flag: true, why: 'Only the last ending counts: this ".pdf.html" file is a web page dressed up as a PDF, and it can show a fake login.' },
        signin: { flag: true, why: 'An invoice never needs you to sign in. This is how fake login pages collect passwords.' },
        overdue: { flag: true, why: '"Overdue" adds pressure so you open the file without thinking.' },
        subject: { flag: false, why: 'An invoice number in the subject is completely ordinary.' },
        sig: { flag: false, why: 'A department sign-off is normal, and proves nothing either way.' },
      } },

    { id: 'mail-prize', type: 'email', topic: 'money', q: 'Good news, apparently. Click what makes this a scam.',
      email: {
        name: 'Rewards Center', address: ['winner@rewards-center-promo.example'], subject: [['Congratulations! You\'ve won', 'won']],
        body: [
          ['You have been selected to receive a $500 Visa gift card. ', ['Just pay a $4.95 shipping fee', 'fee'], ' to receive it.'],
          [['Claim your prize', 'link', 'https://claim-prize-now.example/pay']],
          ['Offer ID: ', ['77812', 'offer'], ' · ', ['Terms apply', 'terms']],
        ],
      },
      spots: {
        won: { flag: true, why: 'You didn\'t enter anything. Unexpected prizes are bait.' },
        fee: { flag: true, why: 'Real prizes don\'t charge a fee. The "shipping fee" is how they get your card number.' },
        link: { flag: true, why: 'The link goes to claim-prize-now.example, a payment page that has nothing to do with Visa.' },
        offer: { flag: false, why: 'An offer ID is just a number. It is decoration, not a warning sign.' },
        terms: { flag: false, why: '"Terms apply" appears on real offers too. It isn\'t a red flag on its own.' },
      } },

    { id: 'mail-reply', type: 'email', topic: 'sender', q: 'You\'ve never heard of this person. Find the red flags.',
      email: {
        name: ['Kim Park', 'name'], address: ['kim.park@unknown-vendor.example'], subject: [['RE: your order', 're']],
        body: [
          ['As discussed, the updated contract is ready for your signature:'],
          [['Contract_v2 (DocuSign)', 'link', 'https://docusign-review.example/contract']],
          [['Have a great week!', 'bye']],
          ['Kim'],
        ],
      },
      spots: {
        re: { flag: true, why: 'A "RE:" from a stranger fakes an earlier conversation so the email feels familiar. Tripwire notices this.' },
        link: { flag: true, why: 'It says DocuSign, but hovering shows docusign-review.example. Real DocuSign links go to docusign.net.' },
        name: { flag: false, why: 'An ordinary person\'s name tells you nothing either way.' },
        bye: { flag: false, why: 'A friendly sign-off is normal in real and fake emails alike.' },
      } },

    { id: 'mail-statement', type: 'email', topic: 'links', q: 'This one comes from the real chase.com. Is everything in it safe?',
      email: {
        name: 'Chase', address: ['no.reply.alerts@', ['chase.com', 'domain']], subject: [['Your statement is ready', 'subject']],
        body: [
          ['Your credit card statement is now available. ', ['Your payment of $214.60 is due on 12/15.', 'due']],
          ['View it at ', ['www.chase.com/statements', 'link', 'https://chase-statement-view.example/login']],
        ],
      },
      spots: {
        link: { flag: true, why: 'The link text says chase.com, but it really goes to chase-statement-view.example. Always hover first.' },
        domain: { flag: false, why: 'chase.com really is Chase\'s address. Even so, a From line can be forged, so check the links too.' },
        subject: { flag: false, why: 'Banks really do send "statement ready" emails.' },
        due: { flag: false, why: 'A due date and amount are normal statement details, with no pressure or threat.' },
      } },
  ];
  if (typeof module === 'object' && module.exports) module.exports = EMAILS;
  root.TW_GAME_EMAILS = EMAILS;
})(typeof self !== 'undefined' ? self : globalThis);

// Provider UI fixture based on Proton's public source selectors, never a real signup.
export const wireguard = `[Interface]\nPrivateKey = ${Buffer.from(Array.from({length:32},(_,i)=>i)).toString('base64')}\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\n[Peer]\nPublicKey = ${Buffer.from(Array.from({length:32},(_,i)=>i)).toString('base64')}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 192.0.2.1:51820\n`;
export function protonFixture(path, options = {}) {
  const downloads = path.includes('downloads');
  // The existing-account flow starts on /login. Before this view existed the fixture served the
  // signup form there, so nothing ever exercised D20's "fill the saved address and press Sign in".
  const login = path.startsWith('/login');
  // refuseSignup models the observed failure: the page consumes the submit and
  // never advances, exactly as when Proton answers the signup POST with 422 and
  // its own UI shows nothing.
  const refuse = options.refuseSignup ? 'true' : 'false';
  // lateVerifyMs models a submission Proton finally accepts (or a slow page): the same document
  // advances to verification long after the submit, with no reload and no human Resume.
  const lateVerify = Number(options.lateVerifyMs || 0);
  const nativeDialog = Boolean(options.nativeWireGuardDialog);
  const optionalPaymentOffer = Boolean(options.optionalPaymentOffer);
  // Each scenario counts its own submissions unless it shares the default key.
  const countKey = JSON.stringify(options.countKey || 'submissions');
  return `<!doctype html><html style="color-scheme:dark"><head><meta charset="utf-8"><title>Proton fixture</title><style>body{background:#0b1016;color:#edf4f5;font:16px system-ui}input,button,textarea{display:block;margin:15px}</style></head><body><main id="app"></main><script>
  const refuseSignup=${refuse};
  const lateVerify=${lateVerify};
  const submissionKey=${countKey};
  const app=document.querySelector('#app');
  function email(){app.innerHTML='<h1>Enter your email address</h1><p>Your Proton Free plan</p><form><input id="email"><button>Start using Proton VPN</button></form><aside>Credit card details are needed for the optional Proton VPN Plus upgrade.</aside>';app.querySelector('form').onsubmit=e=>{e.preventDefault();localStorage.setItem(submissionKey,String(Number(localStorage.getItem(submissionKey)||0)+1));if(!refuseSignup)verify();else if(lateVerify)setTimeout(verify,lateVerify);};}
  function showOptionalPaymentOffer() {
    const offer = document.createElement('dialog');
    offer.open = true;
    offer.innerHTML = '<h2>Optional VPN Plus</h2><label>Card number <input autocomplete="cc-number"></label><button type="button">Continue with the free plan</button>';
    offer.querySelector('button').onclick = () => {
      document.documentElement.dataset.continuedFree = offer.querySelector('input').value === '' ? 'true' : 'false';
      offer.remove();
    };
    app.append(offer);
  }
  function loginView(){app.innerHTML='<h1>Sign in to Proton</h1><form><input id="username" type="email"><button>Sign in</button></form>';app.querySelector('form').onsubmit=e=>{e.preventDefault();localStorage.setItem('loginEmail',document.querySelector('#username').value);loginPassword();};}
  function loginPassword(){app.innerHTML='<h1>Enter your password</h1><form><input id="password" type="password"><button>Sign in</button></form>';}
  function verify(){app.innerHTML='<h1>Human verification</h1><input id="code" autocomplete="one-time-code"><button id="human-done">Simulate completed verification</button>';document.querySelector('#human-done').onclick=choose;}
  function choose(){app.innerHTML='<h1>Set your password</h1><button>Choose my own password</button>';app.querySelector('button').onclick=password;}
  function password(){app.innerHTML='<h1>Set your password</h1><form><input id="password" type="password"><input id="password-repeat" type="password"><button>Set new password</button></form>';app.querySelector('form').onsubmit=e=>{e.preventDefault();if(document.querySelector('#password').value!==document.querySelector('#password-repeat').value)throw new Error('Passwords differ');localStorage.setItem('passwordApplied',document.querySelector('#password').value);location.href='/downloads';};}
  function downloads(){
    const nativeDialog = ${nativeDialog};
    const recommended = nativeDialog ? 'US-FREE#1' : 'NL-FREE#1';
    const alternative = nativeDialog
      ? '<table><tbody><tr><td>NL-PLUS#1</td><td><button type="button">Upgrade</button></td></tr><tr><td>NL-FREE#1</td><td><button type="button" id="eligible">Create</button></td></tr></tbody></table>'
      : '';
    app.innerHTML = '<h1>Downloads</h1><h2>WireGuard configuration</h2><form><input id="certificate-device-name"><input type="radio" id="wg-platform-Router" name="platform"><p>Use the best server according to current load and position: ' + recommended + '</p><div><button type="submit">Create</button></div>' + alternative + '</form>';
    const generate = (server) => {
      const configName = document.querySelector('#certificate-device-name').value;
      localStorage.setItem('generatedName', configName);
      localStorage.setItem('generatedServer', server);
      app.innerHTML = '<h1>Generating configuration…</h1>';
      setTimeout(() => {
        const dialog = document.createElement(nativeDialog ? 'dialog' : 'div');
        if (nativeDialog) dialog.open = true;
        else dialog.setAttribute('role', 'dialog');
        dialog.innerHTML = '<h2>' + server + '</h2><textarea readonly></textarea><button>Download</button>';
        dialog.querySelector('textarea').value = ${JSON.stringify(wireguard)}.replace('[Interface]', '[Interface]\\n# Key for ' + configName);
        app.append(dialog);
      }, 2500);
    };
    app.querySelector('form').onsubmit = event => { event.preventDefault(); generate(recommended); };
    if (nativeDialog) app.querySelector('#eligible').onclick = () => generate('NL-FREE#1');
  }
  ${downloads ? 'downloads();' : login ? 'loginView();' : optionalPaymentOffer ? 'email(); showOptionalPaymentOffer();' : 'email();'}
  </script></body></html>`;
}

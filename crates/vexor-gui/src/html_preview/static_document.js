// Called by DevTools with the trusted preview Document as `this`. The capture is a string
// argument, never part of a script expression. DOMParser's HTML document has no browsing
// context. Never import, adopt, serialize/reparse or insert a node from that document.
function (markup) {
    const doc = this;
    const source = new DOMParser().parseFromString(markup, 'text/html');
    const tags = new Set((
        'a abbr address article aside b bdi bdo blockquote br button caption center cite code col colgroup ' +
        'data datalist dd del details dfn dialog div dl dt em fieldset figcaption figure footer form ' +
        'h1 h2 h3 h4 h5 h6 header hgroup hr i img input ins kbd label legend li main mark menu meter ' +
        'nav ol optgroup option output p picture pre progress q rp rt ruby s samp section select small ' +
        'span strike strong style sub summary sup table tbody td textarea tfoot th thead time tr tt u ul var wbr'
    ).split(' '));
    const skip = new Set('base embed frame frameset iframe link meta noscript object portal script template title'.split(' '));
    const attrs = new Set((
        'align alt bgcolor border cellpadding cellspacing checked class cols colspan dir disabled ' +
        'height hidden id lang max maxlength min multiple open placeholder readonly reversed role ' +
        'rows rowspan selected size span start step style title type value width wrap'
    ).split(' '));
    function attributes(from, to) {
        for (const attr of from.attributes) {
            if (attr.namespaceURI === null && (attrs.has(attr.name) || attr.name.startsWith('data-'))) {
                to.setAttribute(attr.name, attr.value);
            }
        }
    }
    let nodes = 0;
    function copy(from, to, depth) {
        if (depth > 128) throw new Error('HTML exceeds the 128-level preview nesting limit');
        for (let n = from.firstChild; n; n = n.nextSibling) {
            if (++nodes > 30000) throw new Error('HTML exceeds the 30,000-node preview limit');
            if (n.nodeType === Node.TEXT_NODE) {
                to.appendChild(doc.createTextNode(n.data));
            } else if (n.nodeType === Node.ELEMENT_NODE && n.namespaceURI === 'http://www.w3.org/1999/xhtml' && !skip.has(n.localName)) {
                if (!tags.has(n.localName)) {
                    copy(n, to, depth + 1);
                } else {
                    const clean = doc.createElement(n.localName);
                    attributes(n, clean);
                    copy(n, clean, depth + 1);
                    to.appendChild(clean);
                }
            }
        }
    }
    // Build off-DOM, keeping the enforcing CSP meta at the start of the real <head>.
    const head = doc.createDocumentFragment();
    const body = doc.createDocumentFragment();
    copy(source.head, head, 0);
    if (source.body) copy(source.body, body, 0);
    attributes(source.documentElement, doc.documentElement);
    if (source.body) attributes(source.body, doc.body);
    doc.head.appendChild(head);
    doc.body.appendChild(body);
}

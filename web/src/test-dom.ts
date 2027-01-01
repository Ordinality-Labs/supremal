export interface MockEventOptions {
  key?: string;
  ctrlKey?: boolean;
  metaKey?: boolean;
  altKey?: boolean;
  shiftKey?: boolean;
  repeat?: boolean;
  isComposing?: boolean;
}

export interface MockEvent {
  type: string;
  target: MockNode;
  currentTarget: MockNode | null;
  defaultPrevented: boolean;
  ctrlKey: boolean;
  metaKey: boolean;
  altKey: boolean;
  shiftKey: boolean;
  repeat: boolean;
  isComposing: boolean;
  key: string;
  preventDefault(): void;
}

type Listener = (event: MockEvent) => void;

export class MockNode {
  readonly nodeType: number;
  parentNode: MockNode | null = null;
  childNodes: MockNode[] = [];
  protected listeners = new Map<string, Set<Listener>>();

  constructor(nodeType: number) {
    this.nodeType = nodeType;
  }

  get firstChild(): MockNode | null {
    return this.childNodes[0] ?? null;
  }

  get nextSibling(): MockNode | null {
    if (!this.parentNode) return null;
    const index = this.parentNode.childNodes.indexOf(this);
    return index >= 0 ? (this.parentNode.childNodes[index + 1] ?? null) : null;
  }

  get isConnected(): boolean {
    let cur: MockNode | null = this;
    while (cur) {
      if (cur.nodeType === 9) return true;
      cur = cur.parentNode;
    }
    return false;
  }

  get children(): MockElement[] {
    return this.childNodes.filter(
      (node): node is MockElement => node instanceof MockElement,
    );
  }

  appendChild<T extends MockNode>(child: T): T {
    return this.insertBefore(child, null);
  }

  insertBefore<T extends MockNode>(child: T, refNode: MockNode | null): T {
    if (child.parentNode) {
      child.parentNode.removeChild(child);
    }
    child.parentNode = this;
    if (refNode == null) {
      this.childNodes.push(child);
    } else {
      const idx = this.childNodes.indexOf(refNode);
      if (idx < 0) this.childNodes.push(child);
      else this.childNodes.splice(idx, 0, child);
    }
    return child;
  }

  removeChild<T extends MockNode>(child: T): T {
    const idx = this.childNodes.indexOf(child);
    if (idx >= 0) {
      this.childNodes.splice(idx, 1);
      child.parentNode = null;
    }
    return child;
  }

  contains(target: MockNode | null): boolean {
    let cur = target;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentNode;
    }
    return false;
  }

  addEventListener(type: string, listener: Listener): void {
    let set = this.listeners.get(type);
    if (!set) {
      set = new Set();
      this.listeners.set(type, set);
    }
    set.add(listener);
  }

  removeEventListener(type: string, listener: Listener): void {
    this.listeners.get(type)?.delete(listener);
  }

  dispatch(type: string, options: MockEventOptions = {}): MockEvent {
    const event: MockEvent = {
      type,
      target: this,
      currentTarget: null,
      defaultPrevented: false,
      ctrlKey: false,
      metaKey: false,
      altKey: false,
      shiftKey: false,
      repeat: false,
      isComposing: false,
      key: "",
      preventDefault() {
        this.defaultPrevented = true;
      },
      ...options,
    };
    let current: MockNode | null = this;
    while (current) {
      event.currentTarget = current;
      const set = current.listeners.get(type);
      if (set) {
        for (const listener of [...set]) {
          listener.call(current, event);
        }
      }
      current = current.parentNode;
    }
    return event;
  }

  get textContent(): string {
    return this.childNodes.map(child => child.textContent).join("");
  }

  set textContent(value: string) {
    for (const child of this.childNodes) child.parentNode = null;
    this.childNodes = [];
    if (value) {
      this.appendChild(new MockText(String(value)));
    }
  }
}

export class MockText extends MockNode {
  data: string;

  constructor(data: string) {
    super(3);
    this.data = String(data);
  }

  override get textContent(): string {
    return this.data;
  }

  override set textContent(value: string) {
    this.data = String(value);
  }
}

export class MockElement extends MockNode {
  readonly tagName: string;
  readonly localName: string;
  readonly ownerDocument: MockDocument;
  readonly attributes = new Map<string, string>();
  readonly style: Record<string, string> = {};
  id = "";
  className = "";
  hidden = false;
  tabIndex = 0;
  value = "";
  checked = false;
  open = false;
  scrollTop = 0;
  scrolled = false;
  href = "";
  src = "";
  alt = "";
  type = "";
  name = "";
  required = false;
  maxLength = -1;
  isContentEditable = false;
  onclick: unknown = null;
  onchange: unknown = null;
  oninput: unknown = null;
  onkeydown: unknown = null;
  onscroll: unknown = null;
  onsubmit: unknown = null;
  oncancel: unknown = null;

  constructor(tag: string, ownerDocument: MockDocument) {
    super(1);
    this.localName = tag.toLowerCase();
    this.tagName = tag.toLowerCase();
    this.ownerDocument = ownerDocument;
  }

  set innerHTML(_value: string) {
    throw new Error("MockElement must not parse raw innerHTML");
  }

  insertAdjacentHTML(): never {
    throw new Error("MockElement must not parse raw HTML");
  }

  setAttribute(name: string, value: string): void {
    const str = String(value);
    this.attributes.set(name, str);
    if (name === "id") this.id = str;
    else if (name === "class") this.className = str;
    else if (name === "href") this.href = str;
    else if (name === "src") this.src = str;
    else if (name === "alt") this.alt = str;
    else if (name === "type") this.type = str;
    else if (name === "value") this.value = str;
    else if (name === "hidden") this.hidden = true;
  }

  getAttribute(name: string): string | null {
    if (name === "id") return this.id || null;
    if (name === "class") return this.className || null;
    if (name === "href") return this.href || this.attributes.get(name) || null;
    if (name === "src") return this.src || this.attributes.get(name) || null;
    return this.attributes.get(name) ?? null;
  }

  removeAttribute(name: string): void {
    this.attributes.delete(name);
    if (name === "id") this.id = "";
    else if (name === "class") this.className = "";
    else if (name === "hidden") this.hidden = false;
  }

  focus(): void {
    this.ownerDocument.activeElement = this;
  }

  showModal(): void {
    this.open = true;
  }

  close(): void {
    this.open = false;
  }

  scrollIntoView(): void {
    this.scrolled = true;
  }

  reset(): void {
    // no-op for mock forms
  }

  closest(selector: string): MockElement | null {
    let cur: MockNode | null = this;
    while (cur instanceof MockElement) {
      if (selector === "[hidden]" && cur.hidden) return cur;
      if (
        selector.includes("input") &&
        (cur.localName === "input" ||
          cur.localName === "textarea" ||
          cur.localName === "select" ||
          cur.isContentEditable)
      ) {
        return cur;
      }
      cur = cur.parentNode;
    }
    return null;
  }

  querySelector(selector: string): MockElement | null {
    return findElements(this, el => matchesSimple(el, selector))[0] ?? null;
  }

  querySelectorAll(selector: string): MockElement[] {
    return findElements(this, el => matchesSimple(el, selector));
  }
}

export class MockDocument extends MockNode {
  title = "";
  activeElement: MockElement | null = null;
  readonly body: MockElement;

  constructor() {
    super(9);
    this.body = new MockElement("body", this);
    this.appendChild(this.body);
  }

  createElement(tag: string): MockElement {
    return new MockElement(tag, this);
  }

  createElementNS(_ns: string, tag: string): MockElement {
    return this.createElement(tag);
  }

  createTextNode(data: string): MockText {
    return new MockText(data);
  }

  getElementById(id: string): MockElement | null {
    if (!id) return null;
    return findElements(this, el => el.id === id)[0] ?? null;
  }

  querySelector(selector: string): MockElement | null {
    return findElements(this, el => matchesSimple(el, selector))[0] ?? null;
  }

  querySelectorAll(selector: string): MockElement[] {
    return findElements(this, el => matchesSimple(el, selector));
  }
}

function matchesSimple(el: MockElement, selector: string): boolean {
  if (selector.startsWith(".")) {
    const cls = selector.slice(1);
    return el.className.split(/\s+/).includes(cls);
  }
  if (selector.startsWith("#")) {
    return el.id === selector.slice(1);
  }
  const attrMatch = /^\[([\w-]+)="([^"]+)"\]$/.exec(selector);
  if (attrMatch && attrMatch[1] && attrMatch[2]) {
    return el.getAttribute(attrMatch[1]) === attrMatch[2];
  }
  return el.localName === selector.toLowerCase();
}

export function findElements(
  root: MockNode,
  predicate: (el: MockElement) => boolean = () => true,
): MockElement[] {
  const matched: MockElement[] = [];
  function visit(node: MockNode): void {
    if (node instanceof MockElement && predicate(node)) {
      matched.push(node);
    }
    for (const child of node.childNodes) {
      visit(child);
    }
  }
  visit(root);
  return matched;
}

export function withClass(root: MockNode, name: string): MockElement[] {
  return findElements(root, el => el.className.split(/\s+/).includes(name));
}

export function findButton(root: MockNode, label: string): MockElement | undefined {
  return findElements(
    root,
    el => el.localName === "button" && el.textContent === label,
  )[0];
}

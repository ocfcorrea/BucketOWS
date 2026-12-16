import { Prism } from 'prism-react-renderer'

// Os scripts de gramática em `prismjs/components/*` registram linguagens em `globalThis.Prism`.
;(globalThis as unknown as { Prism: typeof Prism }).Prism = Prism

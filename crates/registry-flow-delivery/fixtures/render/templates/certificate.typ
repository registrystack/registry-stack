#let p = json(bytes(sys.inputs.data))
#let l = p.labels.en
#set text(font: "Libertinus Serif", lang: "en", size: 12pt)
#set page(paper: "a4", margin: 24mm)
#align(center)[
  #text(size: 26pt, weight: "bold")[#l.certificate]
  #line(length: 100%)
  #v(12mm)
  #text(size: 18pt)[#p.data.name]
  #v(10mm)
  #l.issued #p.issuedAt
  #v(1fr)
  #l.sample
]

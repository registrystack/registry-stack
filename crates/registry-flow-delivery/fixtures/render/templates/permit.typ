#let p = json(bytes(sys.inputs.data))
#let l = p.labels.en
#set text(font: "Libertinus Serif", lang: "en", size: 12pt)
#set page(paper: "a4", margin: 24mm)
#text(size: 24pt, weight: "bold")[#l.permit]
#line(length: 100%)
#p.data.permit

*#l.capacity* #p.data.capacity

*#l.conditions* #p.data.conditions

#l.issued #p.issuedAt
#v(1fr)
#l.sample

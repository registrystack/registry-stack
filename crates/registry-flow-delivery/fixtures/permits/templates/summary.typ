#let p = json(bytes(sys.inputs.data))
#let l = p.labels.en
#set text(font: "Libertinus Serif", lang: "en", size: 12pt)
#set page(paper: "a5", margin: 15mm)
#text(size: 19pt, weight: "bold")[#l.permit]
#h(1fr)
#l.summary

#line(length: 100%)
#text(size: 16pt, weight: "bold")[#l.capacity #p.data.capacity]

*#l.conditions*

#p.data.conditions

#v(1fr)
#line(length: 100%)
#l.reference #p.data.permit

#l.issued #p.issuedAt

#l.sample

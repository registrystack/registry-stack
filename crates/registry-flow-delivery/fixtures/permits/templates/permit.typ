#let p = json(bytes(sys.inputs.data))
#let l = p.labels.en
#set text(font: "Libertinus Serif", lang: "en", size: 12pt)
#set page(paper: "a4", margin: 24mm)
#text(size: 26pt, weight: "bold")[#l.permit]
#line(length: 100%, stroke: 1pt)

*#l.reference* #p.data.permit

*#l.issued* #p.issuedAt

#v(6mm)
#text(size: 16pt, weight: "bold")[#l.capacity]

#text(size: 22pt)[#p.data.capacity]

#v(6mm)
#text(size: 16pt, weight: "bold")[#l.conditions]

#p.data.conditions

#v(1fr)
#l.sample

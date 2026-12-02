# telco-cert-lab, in gewone woorden

[English version](README.md)

## Wat is dit?

Zes oefeningen die samen **één nacht bij de CERT van een telecombedrijf** naspelen. De CERT is het team dat in actie komt als er echt iets misgaat.

Het bedrijf heet **NKT** en is verzonnen. Alle data is nep, maar wel gemaakt in de echte formaten. Zo kun je oefenen zonder echte klantgegevens.

## Hoe de nacht verloopt

```
alerts  ->  SOC (sorteert alles)  ->  CERT (lost het op)  ->  melding aan de overheid
            missie 1                  missie 2 t/m 5          missie 6
```

## De zes missies

| # | Missie | Wat er gebeurt | Wat je leert |
|---|---|---|---|
| 1 | Nachtdienst | Er liggen 16 meldingen. Welke zijn echt dringend? | Prioriteren: hoe erg is het, en hoe zeker is het? |
| 2 | Phishing | Een medewerker klikte op een nepmail "van de servicedesk". | Een mail ontleden: waar komt hij echt vandaan, en waar gaat de link heen? |
| 3 | SIM-swap | Een klant raakt zijn telefoonnummer kwijt, en daarna zijn spaargeld. | Zoeken in logs: welke medewerker zette het nummer over, en bij hoeveel anderen deed hij dat? |
| 4 | DDoS | De internetlijn van een klant wordt platgelegd. | In netwerkdata zien wie wordt aangevallen, en hoe. |
| 5 | Gehackte server | Iemand raadde het wachtwoord van een server en bleef binnen. | Inbraaksporen vinden, en een verborgen opdracht ontcijferen. |
| 6 | Melden en delen | Het incident moet gemeld worden. | De deadlines van de nieuwe wet (24 uur, 72 uur, 1 maand), en wat je wel en niet deelt met andere CERTs. |

Elke missie begint met een korte uitleg en een klein voorbeeld. Daarna krijg je de data.

## Spelen

Je hebt alleen Python nodig.

```
python check.py 1        missie 1 spelen
python check.py status   je voortgang bekijken
```

De computer controleert je antwoorden. Na twee foute pogingen krijg je een hint. De antwoorden staan niet leesbaar in de repo.

## Waar dit naartoe gaat

Dit lab is een eerste versie. Het doel is een **oefenomgeving waarmee een telecom-CERT nieuwe analisten inwerkt**: ze oefenen echte telco-aanvallen op nepdata, voordat ze met echte data werken. Zie de [roadmap](ROADMAP.md) (in het Engels).

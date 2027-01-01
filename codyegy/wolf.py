"""Portable raster rendering for the CodyEgy wolf badge."""
from pathlib import Path
from PIL import Image, ImageDraw, ImageFilter, ImageFont

def render_wolf_mark(output_path, size=512):
    if size < 128:
        raise ValueError("size must be at least 128")
    scale = 2
    dims = 512 * scale
    im = Image.new("RGBA", (dims, dims), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    def p(seq):
        return [(int(x * scale), int(y * scale)) for x, y in seq]
    d.ellipse((32*scale,32*scale,480*scale,480*scale), fill="#071321", outline="#168fc4", width=7*scale)
    d.ellipse((48*scale,48*scale,464*scale,464*scale), outline="#236b91", width=2*scale)
    head=[(115,365),(92,105),(213,166),(256,139),(299,166),(420,105),(397,365),(359,435),(256,449),(153,435)]
    mask=Image.new("L",im.size,0); ImageDraw.Draw(mask).polygon(p(head),fill=255)
    glow=mask.filter(ImageFilter.GaussianBlur(13*scale))
    layer=Image.new("RGBA",im.size,(75,205,255,0)); layer.putalpha(glow.point(lambda v:int(v*.78)))
    im=Image.alpha_composite(im,layer); d=ImageDraw.Draw(im)
    d.polygon(p(head),fill="#0b1c30",outline="#d9f5ff",width=12*scale)
    face=[(130,335),(119,145),(211,197),(256,182),(301,197),(393,145),(382,335),(351,408),(256,421),(161,408)]
    d.polygon(p(face),fill="#eafaff",outline="#5de2ff",width=5*scale)
    d.polygon(p([(145,170),(205,220),(235,280),(190,255),(154,274)]),fill="#d9f8ff")
    d.polygon(p([(367,170),(307,220),(277,280),(322,255),(358,274)]),fill="#e8f8ff")
    eyes=[[(151,282),(218,263),(245,287),(207,303)],[(361,282),(294,263),(267,287),(305,303)]]
    for eye in eyes:
        em=Image.new("L",im.size,0); ImageDraw.Draw(em).polygon(p(eye),fill=255)
        eg=em.filter(ImageFilter.GaussianBlur(8*scale))
        red=Image.new("RGBA",im.size,(255,35,70,0)); red.putalpha(eg.point(lambda v:int(v*.9)))
        im=Image.alpha_composite(im,red); d=ImageDraw.Draw(im); d.polygon(p(eye),fill="#ff3d54")
    d.polygon(p([(256,273),(226,326),(256,348),(286,326)]),fill="#d8f5ff",outline="#5de2ff",width=4*scale)
    d.line(p([(218,357),(256,378),(294,357)]),fill="#8deaff",width=7*scale)
    d.line(p([(235,385),(256,398),(277,385)]),fill="#8deaff",width=7*scale)
    d.line(p([(182,337),(218,346)]),fill="#e6fbff",width=5*scale)
    d.line(p([(330,337),(294,346)]),fill="#e6fbff",width=5*scale)
    try: font=ImageFont.truetype("DejaVuSansMono.ttf",23*scale)
    except OSError: font=ImageFont.load_default()
    label="CODER4SILNT"; box=d.textbbox((0,0),label,font=font)
    d.text(((dims-(box[2]-box[0]))//2,461*scale),label,font=font,fill="#9deaff")
    resampling = getattr(Image, "Resampling", Image)
    im = im.resize((size, size), resampling.LANCZOS)
    target=Path(output_path); target.parent.mkdir(parents=True,exist_ok=True)
    im.save(target,format="PNG",optimize=True)
    return target

declare module 'three' {
  export const SRGBColorSpace: 'srgb';

  export class CanvasTexture {
    constructor(canvas: HTMLCanvasElement);
    colorSpace: typeof SRGBColorSpace;
  }

  export class SpriteMaterial {
    constructor(parameters: {
      map: CanvasTexture;
      transparent?: boolean;
      depthWrite?: boolean;
      depthTest?: boolean;
    });
  }

  export class Sprite {
    constructor(material: SpriteMaterial);
    scale: {
      set(x: number, y: number, z: number): void;
    };
  }
}

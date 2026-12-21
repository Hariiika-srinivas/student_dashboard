import type { GpsReading } from '../types/attendance';

const EARTH_RADIUS_METERS = 6_371_000;

/**
 * Client-side Haversine distance helper for Admin map/UI previews ONLY.
 * All attendance geofence pass/fail decisions are enforced strictly on the backend.
 */
export function calculateDistanceMetersPreview(
  lat1: number,
  lon1: number,
  lat2: number,
  lon2: number,
): number {
  const toRad = (deg: number) => (deg * Math.PI) / 180;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a =
    Math.sin(dLat / 2) * Math.sin(dLat / 2) +
    Math.cos(toRad(lat1)) *
      Math.cos(toRad(lat2)) *
      Math.sin(dLon / 2) *
      Math.sin(dLon / 2);
  const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
  return EARTH_RADIUS_METERS * c;
}

export class GeolocationVerificationError extends Error {
  code: 'PERMISSION_DENIED' | 'POSITION_UNAVAILABLE' | 'TIMEOUT' | 'UNSUPPORTED';

  constructor(
    code: 'PERMISSION_DENIED' | 'POSITION_UNAVAILABLE' | 'TIMEOUT' | 'UNSUPPORTED',
    message: string,
  ) {
    super(message);
    this.name = 'GeolocationVerificationError';
    this.code = code;
  }
}

/**
 * Requests a fresh high-accuracy GPS reading from the device (no cached coordinates).
 * Manual coordinate entry is never permitted for students.
 */
export function getFreshGpsReading(timeoutMs = 15_000): Promise<GpsReading> {
  return new Promise((resolve, reject) => {
    if (typeof navigator === 'undefined' || !navigator.geolocation) {
      reject(
        new GeolocationVerificationError(
          'UNSUPPORTED',
          'Location access is required to mark attendance. Enable location permission and try again.',
        ),
      );
      return;
    }

    navigator.geolocation.getCurrentPosition(
      (position) => {
        const reading: GpsReading = {
          latitude: position.coords.latitude,
          longitude: position.coords.longitude,
          accuracy: position.coords.accuracy,
          timestamp: position.timestamp || Date.now(),
        };
        resolve(reading);
      },
      (error) => {
        if (error.code === error.PERMISSION_DENIED) {
          reject(
            new GeolocationVerificationError(
              'PERMISSION_DENIED',
              'Location access is required to mark attendance. Enable location permission and try again.',
            ),
          );
          return;
        }
        if (error.code === error.TIMEOUT) {
          reject(
            new GeolocationVerificationError(
              'TIMEOUT',
              'Unable to verify your location accurately. Move to an open area and try again.',
            ),
          );
          return;
        }
        reject(
          new GeolocationVerificationError(
            'POSITION_UNAVAILABLE',
            'Unable to verify your location accurately. Move to an open area and try again.',
          ),
        );
      },
      {
        enableHighAccuracy: true,
        maximumAge: 0,
        timeout: timeoutMs,
      },
    );
  });
}

export function buildOpenStreetMapLink(latitude: number, longitude: number): string {
  return `https://www.openstreetmap.org/?mlat=${encodeURIComponent(latitude)}&mlon=${encodeURIComponent(longitude)}#map=19/${encodeURIComponent(latitude)}/${encodeURIComponent(longitude)}`;
}

export function buildOpenStreetMapEmbedUrl(latitude: number, longitude: number): string {
  const delta = 0.0016;
  const bbox = `${(longitude - delta).toFixed(6)},${(latitude - delta).toFixed(6)},${(longitude + delta).toFixed(6)},${(latitude + delta).toFixed(6)}`;
  return `https://www.openstreetmap.org/export/embed.html?bbox=${encodeURIComponent(bbox)}&layer=mapnik&marker=${encodeURIComponent(`${latitude},${longitude}`)}`;
}

export const LOCATION_SECURITY_NOTE =
  'Location is verified server-side with fresh GPS readings and Haversine distance checks. Browser GPS cannot guarantee absolute protection against OS-level spoofing; on Android builds, mock-location checks and Play Integrity should be treated as additional risk signals rather than absolute proof.';

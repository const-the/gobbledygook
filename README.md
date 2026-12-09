# gobbledygook

## serwer ma wiedzieć jak najmniej i odpowiadać za jak najmniej - główne założenie


## logowanie
jako logowanie używamy uwierzytelnianie się podpisem asymetrycznym. Przy zakładaniu konta podajemy serwerowi klucz publiczny i używamy swojego prywatnego klucza żeby się zalogować.

1. Wysyłamy serwerowi losową liczbę i nasz uid + prosimy żeby nam też wysłał liczbe (można zaimplementować że serwer pamięta które liczby podpisał żeby mieć pewność że się nie powtórzą)
2. Serwer podpisuję wysłaną przez nas liczbe swoim kluczem prywatnym i przesyła nam ją wraz z drugą liczbą którą my mamy podpisać
3. Sprawdzamy czy podpis serwera sie zgadza i podpisujemy liczbę wysłaną przez serwer oraz uid na który chcemy się zalogować i wysyłamy je serwerowi żeby sie zalogować

## jak widzi wiadomości serwer?
jako że chcemy żeby serwer wiedział jak najmniej, to jedyne co widzi serwer to że nasze wiadomości są ciągiem znaków base64 i tyle. Nie widzi timestamp, nie widzi rodzaju wiadomości, nie widzi niczego czego nie musi przechować. Widzi jedynie kolejność wysłania
** Wszystkie te informacje które normalnie są w wiadomości muszą być zawarte w zaszyfrowanej wiadomości **

## jak klient układa wiadomość
jako że serwer nie ma wiedzieć nic o wiadomości to cała logika do sprawdzania typów wiadomości oraz dodawania metadanych jest po stronie klienta.
kroki robione przez klienta aby dobrze sformatować wiadomość:

1. klient normalnie pisze wiadomość którą chce wysłać, niezależnie czy jest to plik czy normalny tekst
2. klient oblicza skrót wiadomości i podpisuję go swoim kluczem prywatnym i dodaje do obiektu informacje o tym jakie ma uid 
3. klient soli obiekt i oblicza z niego skrót który wysyła do TSA, i dodaje sól oraz token do obiektu
4. klient szyfruje obiekt wiadmości za pomocą ustalonego klucza symetrycznego szyfrem AEAD (jako AD dodajemy użyty nonce) i wysyła zaszyfrowany obiekt razem z nonce użytym do zaszyfrowania go na serwer

## jak klient rozszyfrowuje wiadomość
troche się to będzie różniło od odwrotności szyfrowania ale niewiele

1. klient sprawdza czy GMAC zgadza się z obliczonym GMAC zaszyfrowanej wiadomości + nonce i jeśli tak to zaczyna odszyfrowanie za pomocą klucza symetrycznego i nonce
2. klient oblicza skrót z solonego obiektu wiadomości i sprawdza czy skrót zgadza się z tym co jest w TSA token, jeśli tak to kontynuuje, jeśli nie odrzuca wiadomość
3. klient oblicza skrót samej wiadomości napisanej przez nadawce i sprawdza czy zgadza się z podpisem, do sprawdzeniu podpisu używa klucza publicznego przypisanego do uid podanego w obiekcie, jeśli nie jest zgodne odrzuca, jeśli jest kontynuuję
4. klient sprawdza wiadomość czy nie zawiera tzw. magicznych bitów, żeby zobaczyć czy nadawca nie wysłał jakiegoś rodzaju pliku (można dodać pole do obiektu ale idk na razie). Jeśli tak to wyświetla to jako plik, jeśli nie to wiadomość
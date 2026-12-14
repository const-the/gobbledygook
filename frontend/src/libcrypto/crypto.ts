export function generateNonce(length: number): string {
    // TODO jakieś losowanie
    return "a".repeat(length);
}
export function generateKeypair(): [string, string]{
    // TODO
    const priv = "4"
    const pub = ">4"
    return [priv, pub]
}
export function asym_sign(data: string, priv_key: string): string {
    // TODO
    return "podpisane dane"
}
export function asym_verify(signed_data: string, pub_key: string): boolean {
    // TODO
    return true
}
export function uid_hash(data: string){
    // TODO
    return "chrząszcz"
}
// TODO
// pewnie przydadzą się jeszcze funkcje takie jak:
// hash() (bo uid_hash będzie taki w miarę krótki by uid było któtkie I guess)
// hmac()
// hmac_verify()
// ... i wiele więcej✨✨✨
